// Package ratelimit tracks exact sliding windows for each rule/site/path/client.
package ratelimit

import (
	"fmt"
	"hash/maphash"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http/httpguts"

	"mogate/internal/cluster"
	"mogate/internal/engine/challenge"
	"mogate/internal/model"
)

const (
	shardCount    = 32
	keysPerShard  = 1024
	slotsPerShard = 65536 // At most 16 MiB of retained request timestamps.
)

type Limiter struct {
	seed   maphash.Seed
	start  time.Time
	shards [shardCount]shard
	stop   chan struct{}
	done   chan struct{}
	once   sync.Once
}
type shard struct {
	sync.Mutex
	entries map[uint64]*window
	slots   int
}
type window struct {
	times                []int64
	head, size           int
	bannedUntil, expires int64
}

func New() *Limiter {
	l := &Limiter{seed: maphash.MakeSeed(), start: time.Now(), stop: make(chan struct{}), done: make(chan struct{})}
	for i := range l.shards {
		l.shards[i].entries = make(map[uint64]*window)
	}
	go l.cleanup()
	return l
}
func (l *Limiter) Close() { l.once.Do(func() { close(l.stop) }); <-l.done }
func (l *Limiter) cleanup() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	defer close(l.done)
	for {
		select {
		case <-ticker.C:
			l.sweep(time.Since(l.start).Nanoseconds())
		case <-l.stop:
			return
		}
	}
}
func (l *Limiter) sweep(now int64) {
	for i := range l.shards {
		s := &l.shards[i]
		s.Lock()
		for key, w := range s.entries {
			if w.expires <= now {
				s.remove(key)
			}
		}
		s.Unlock()
	}
}

func (s *shard) remove(key uint64) {
	s.slots -= len(s.entries[key].times)
	delete(s.entries, key)
}

// Prefer one-off paths over busy windows, and keep active bans until
// there are no unbanned candidates in the sample.
func (w *window) evictBefore(other *window, now int64) bool {
	if w.bannedUntil > now || other.bannedUntil > now {
		return w.bannedUntil < other.bannedUntil
	}
	if w.size != other.size && (w.size > 1 || other.size > 1) {
		return w.size < other.size
	}
	return w.expires < other.expires
}

func (s *shard) evict(keep uint64, now int64) {
	var victim uint64
	var candidate *window
	seen := 0
	for key, w := range s.entries {
		if key == keep {
			continue
		}
		if w.expires <= now {
			s.remove(key)
			return
		}
		if candidate == nil || w.evictBefore(candidate, now) {
			victim, candidate = key, w
		}
		seen++
		if seen == 32 {
			break
		}
	}
	if candidate != nil {
		s.remove(victim)
	}
}

func Validate(r model.CCRule) error {
	switch r.KeyType {
	case "", "ip":
	case "header", "cookie", "query":
		if len(r.KeyName) == 0 || len(r.KeyName) > 256 || strings.TrimSpace(r.KeyName) != r.KeyName ||
			strings.ContainsAny(r.KeyName, "\x00\r\n") || r.KeyType != "query" && !httpguts.ValidHeaderFieldName(r.KeyName) {
			return fmt.Errorf("invalid CC key_name for %s", r.KeyType)
		}
	default:
		return fmt.Errorf("invalid CC key_type %q", r.KeyType)
	}
	if r.MaxRequests < 1 || r.MaxRequests > slotsPerShard || r.BanSeconds < 0 || r.BanSeconds > 315360000 || r.WindowSeconds < 1 || r.WindowSeconds > 315360000 {
		return fmt.Errorf("invalid CC limit: max_requests must be 1..%d and durations must fit ten years", slotsPerShard)
	}
	if r.Action != "block" && r.Action != "challenge" {
		return fmt.Errorf("invalid CC action %q", r.Action)
	}
	if r.PathPattern != "*" && !strings.HasPrefix(r.PathPattern, "/") {
		return fmt.Errorf("invalid path_pattern %q", r.PathPattern)
	}
	return nil
}

type policyRule struct {
	rule    model.CCRule
	pattern *regexp.Regexp
}
type Detector struct {
	remote  *cluster.Adapter
	limiter *Limiter
	rules   []policyRule
}

// Compile builds an immutable policy. Unchanged rules retain their windows
// across unrelated site, engine and IP-list changes.
func Compile(l *Limiter, rules []model.CCRule) (*Detector, error) {
	d := &Detector{limiter: l}
	for _, r := range rules {
		if err := Validate(r); err != nil {
			return nil, err
		}
		if !r.Enabled {
			continue
		}
		pattern := strings.ReplaceAll(regexp.QuoteMeta(r.PathPattern), `\*`, ".*")
		re, err := regexp.Compile("(?s)^" + pattern + "$")
		if err != nil {
			return nil, err
		}
		d.rules = append(d.rules, policyRule{r, re})
	}
	return d, nil
}

func (d *Detector) Detect(site model.Site, req *http.Request, ip string, except func(string) bool) model.Verdict {
	if !site.Engines.CC {
		return model.Verdict{}
	}
	for _, p := range d.rules {
		r := p.rule
		if r.SiteID != "" && r.SiteID != "*" && r.SiteID != site.ID {
			continue
		}
		if !p.pattern.MatchString(req.URL.Path) || except != nil && except(r.ID) {
			continue
		}
		key := businessKey(r, req)
		fallback := key == ""
		if fallback {
			key = ip
		}
		allowed := d.limiter.allow(r, site.ID, req.URL.Path, key, fallback)
		if d.remote != nil {
			allowed = d.remote.Allow(req.Context(), r, site.ID, req.URL.Path, key, fallback, allowed)
		}
		if !allowed {
			if r.Action == "challenge" && challenge.Passed(req, site, ip) {
				continue
			}
			return model.Verdict{Engine: "cc", AttackType: "CC", RuleID: r.ID, RuleMsg: r.Name, Action: r.Action, StatusCode: 403}
		}
	}
	return model.Verdict{}
}

func businessKey(rule model.CCRule, req *http.Request) string {
	switch rule.KeyType {
	case "header":
		if strings.EqualFold(rule.KeyName, "Host") {
			return req.Host
		}
		return req.Header.Get(rule.KeyName)
	case "cookie":
		if c, err := req.Cookie(rule.KeyName); err == nil {
			return c.Value
		}
	case "query":
		return req.URL.Query().Get(rule.KeyName)
	}
	return ""
}

// Allow expects a validated rule. Hashing the entire tuple avoids retaining
// potentially very large request paths or their backing request buffers.
func (l *Limiter) Allow(r model.CCRule, site, path, ip string) bool {
	return l.allow(r, site, path, ip, true)
}

// An explicit value equal to another client's IP must never consume that
// client's fallback budget. Store only keyed hashes, never credentials.
func (l *Limiter) allow(r model.CCRule, site, path, value string, fallback bool) bool {
	key := maphash.Comparable(l.seed, struct {
		ID, Site, Path, KeyType, KeyName, Value string
		Fallback                                bool
		Window, Limit, Ban                      int
	}{r.ID, site, path, r.KeyType, r.KeyName, value, fallback, r.WindowSeconds, r.MaxRequests, r.BanSeconds})
	s := &l.shards[key%shardCount]
	s.Lock()
	defer s.Unlock()
	return s.allow(key, r, time.Since(l.start).Nanoseconds())
}

func (s *shard) allow(key uint64, r model.CCRule, now int64) bool {
	w := s.entries[key]
	if w == nil {
		if len(s.entries) >= keysPerShard {
			s.evict(key, now)
		}
		w = &window{}
		s.entries[key] = w
	}
	if now < w.bannedUntil {
		return false
	}
	span := int64(r.WindowSeconds) * int64(time.Second)
	for w.size > 0 && w.times[w.head] <= now-span {
		w.size--
		w.head = (w.head + 1) % len(w.times)
	}
	if w.size >= r.MaxRequests {
		if r.BanSeconds > 0 {
			w.bannedUntil = now + int64(r.BanSeconds)*int64(time.Second)
			w.expires = w.bannedUntil
			w.head, w.size = 0, 0 // restart with a fresh window after the penalty
			s.slots -= len(w.times)
			w.times = nil
		}
		return false
	}
	if w.size == len(w.times) {
		n := min(max(1, w.size*2), r.MaxRequests)
		extra := n - w.size
		for s.slots+extra > slotsPerShard {
			s.evict(key, now)
		}
		grown := make([]int64, n)
		copied := copy(grown, w.times[w.head:])
		copy(grown[copied:], w.times[:w.head])
		w.head, w.times = 0, grown
		s.slots += extra
	}
	w.times[(w.head+w.size)%len(w.times)] = now
	w.size++
	w.expires = now + span
	return true
}

// WithCluster returns a detached detector sharing only immutable rules and
// the existing local windows, which remain warm if Redis becomes unavailable.
func (d Detector) WithCluster(c *cluster.Adapter) *Detector {
	d.remote = nil
	if c.DistributedCC() {
		d.remote = c
	}
	return &d
}
