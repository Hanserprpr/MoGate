package api

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"mogate/internal/model"
	"mogate/internal/proxy"
)

// Compile the policy and trusted-proxy resolver together. A reload must never
// check addresses resolved using one revision against another revision's ACL.
type adminAccess struct {
	resolver *proxy.RealIPResolver
	allow    []netip.Prefix
}

func (s *Server) adminPolicy(v model.Settings, caller *http.Request) (*adminAccess, error) {
	resolver, err := proxy.NewRealIPResolver(v)
	if err != nil {
		return nil, bad(err.Error())
	}
	policy := &adminAccess{resolver: resolver}
	for _, raw := range v.AdminAllowIPs {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			ip, e := netip.ParseAddr(raw)
			if e != nil || ip.Zone() != "" {
				return nil, bad("invalid admin_allow_ips IP or CIDR")
			}
			prefix = netip.PrefixFrom(ip, ip.BitLen())
		}
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return nil, bad("invalid admin_allow_ips CIDR")
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		policy.allow = append(policy.allow, prefix.Masked())
	}
	if caller != nil && (!policy.permits(s.proxy.ClientIP(caller)) || !policy.permits(resolver.Resolve(caller))) {
		return nil, bad("admin_allow_ips 必须包含当前管理员 IP")
	}
	return policy, nil
}

func (p *adminAccess) permits(raw string) bool {
	if len(p.allow) == 0 {
		return true
	}
	ip, err := netip.ParseAddr(raw)
	if err == nil {
		for _, prefix := range p.allow {
			if prefix.Contains(ip.Unmap()) {
				return true
			}
		}
	}
	return false
}

// Shard by a fixed-size digest so a concurrent burst for the same account
// cannot race through the fifth failure, even while bcrypt is running.
type loginShard struct {
	sync.Mutex
	attempts map[[32]byte]*failures
	nextGC   time.Time
}

type failures struct {
	times []time.Time
	until time.Time
}

func (s *Server) checkLogin(ip string, req model.Login, verify func() (any, error)) (any, error) {
	key := sha256.Sum256([]byte(ip + "\x00" + req.Username))
	bucket := &s.loginLimits[int(key[0])%len(s.loginLimits)]
	bucket.Lock()
	defer bucket.Unlock()
	now := time.Now()
	if bucket.attempts == nil {
		bucket.attempts = make(map[[32]byte]*failures)
	}
	if !now.Before(bucket.nextGC) {
		for k, f := range bucket.attempts {
			if !now.Before(f.until) && !f.times[len(f.times)-1].After(now.Add(-5*time.Minute)) {
				delete(bucket.attempts, k)
			}
		}
		bucket.nextGC = now.Add(time.Minute)
	}
	f := bucket.attempts[key]
	if f != nil && now.Before(f.until) {
		return nil, locked(f.until.Sub(now))
	}
	if f == nil && len(bucket.attempts) >= 1024 {
		return nil, locked(bucket.nextGC.Sub(now))
	}
	data, err := verify()
	if err == nil {
		if _, ok := data.(model.LoginResult); ok {
			delete(bucket.attempts, key)
		}
		return data, nil
	}
	if err != unauthorized {
		return nil, err
	}
	if f == nil {
		f = &failures{}
		bucket.attempts[key] = f
	}
	now = time.Now()
	for len(f.times) > 0 && !f.times[0].After(now.Add(-5*time.Minute)) {
		f.times = f.times[1:]
	}
	f.times = append(f.times, now)
	if len(f.times) >= 5 {
		f.until = now.Add(15 * time.Minute)
		return nil, locked(15 * time.Minute)
	}
	return nil, err
}

func locked(d time.Duration) error {
	return &clientError{http.StatusTooManyRequests, fmt.Sprintf("登录失败次数过多，请在 %d 秒后重试", (d+time.Second-1)/time.Second)}
}
