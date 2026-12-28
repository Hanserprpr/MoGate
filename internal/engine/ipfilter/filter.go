// Package ipfilter publishes immutable, address-family-specific prefix tables.
package ipfilter

import (
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"mogate/internal/model"
)

type Filter struct{ current atomic.Pointer[tables] }
type tables struct{ allow, deny index }
type index struct {
	prefixes map[netip.Prefix][]model.IPRule
	v4, v6   []int
}

func prefix(s string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return p, err
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return p, fmt.Errorf("ambiguous mapped IPv4 prefix %q", s)
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}

func Validate(r model.IPRule) error {
	_, err := validatedPrefix(r)
	return err
}

func validatedPrefix(r model.IPRule) (netip.Prefix, error) {
	if r.ListType != "whitelist" && r.ListType != "blacklist" {
		return netip.Prefix{}, fmt.Errorf("invalid list_type %q", r.ListType)
	}
	if r.DurationSeconds < 0 {
		return netip.Prefix{}, fmt.Errorf("negative duration_seconds")
	}
	return prefix(r.IPCIDR)
}

func cloneRule(r model.IPRule) model.IPRule {
	if r.ExpiresAt != nil {
		t := *r.ExpiresAt
		r.ExpiresAt = &t
	}
	return r
}

func (f *Filter) Reload(rules []model.IPRule) error {
	publish, err := f.Prepare(rules)
	if err == nil {
		publish()
	}
	return err
}

// Prepare builds an immutable table before the caller commits to storage.
func (f *Filter) Prepare(rules []model.IPRule) (func(), error) {
	var next tables
	for _, r := range rules {
		p, err := validatedPrefix(r)
		if err != nil {
			return nil, err
		}

		table := &next.deny
		if r.ListType == "whitelist" {
			table = &next.allow
		}
		if table.prefixes == nil {
			table.prefixes = make(map[netip.Prefix][]model.IPRule)
		}
		table.prefixes[p] = append(table.prefixes[p], cloneRule(r))
		lengths := &table.v6
		if p.Addr().Is4() {
			lengths = &table.v4
		}
		if !slices.Contains(*lengths, p.Bits()) {
			*lengths = append(*lengths, p.Bits())
		}
	}
	for _, bits := range [][]int{next.allow.v4, next.allow.v6, next.deny.v4, next.deny.v6} {
		slices.Sort(bits)
		slices.Reverse(bits)
	}
	return func() { f.current.Store(&next) }, nil
}

func (f *Filter) Match(ip string) (model.IPRule, bool) { return f.MatchExcept(ip, nil) }

func (f *Filter) MatchExcept(ip string, except func(string) bool) (model.IPRule, bool) {
	r, ok := f.lookup("", ip, except)
	return cloneRule(r), ok
}

func (f *Filter) lookup(siteID, ip string, except func(string) bool) (model.IPRule, bool) {
	t := f.current.Load()
	if t == nil || len(t.allow.prefixes)+len(t.deny.prefixes) == 0 {
		return model.IPRule{}, false
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return model.IPRule{}, false
	}
	addr = addr.Unmap()
	now := time.Now()
	if r, ok := t.allow.match(siteID, addr, now, nil); ok {
		return r, true
	}
	return t.deny.match(siteID, addr, now, except)
}

func (table *index) match(siteID string, addr netip.Addr, now time.Time, except func(string) bool) (model.IPRule, bool) {
	widths := table.v6
	if addr.Is4() {
		widths = table.v4
	}
	for _, n := range widths {
		p := netip.PrefixFrom(addr, n).Masked()
		for _, r := range table.prefixes[p] {
			if r.SiteID != "" && r.SiteID != siteID {
				continue
			}
			if r.ExpiresAt != nil && !r.ExpiresAt.After(now) {
				continue
			}
			if except != nil && except(r.ID) {
				continue
			}
			return r, true
		}
	}
	return model.IPRule{}, false
}

func (f *Filter) Detect(site model.Site, _ *http.Request, ip string, except func(string) bool) model.Verdict {
	r, ok := f.lookup(site.ID, ip, except)
	if !ok {
		return model.Verdict{}
	}
	if r.ListType == "whitelist" {
		return model.Verdict{Action: "allow", RuleID: r.ID, Engine: "ipfilter"}
	}
	return model.Verdict{Engine: "ipfilter", AttackType: "IP", RuleID: r.ID, RuleMsg: r.Reason, MatchedPayload: ip, Action: "block", StatusCode: 403}
}

// MatchSite checks the same site and global precedence used by Detect.
func (f *Filter) MatchSite(siteID, ip string) (model.IPRule, bool) {
	r, ok := f.lookup(siteID, ip, nil)
	return cloneRule(r), ok
}
