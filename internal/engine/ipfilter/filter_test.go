package ipfilter

import (
	"mogate/internal/model"
	"sync"
	"testing"
	"time"
)

func TestPrefixesExpiryAndAtomicReload(t *testing.T) {
	var f Filter
	before, after := time.Now().Add(-time.Minute), time.Now().Add(time.Minute)
	rules := []model.IPRule{
		{ID: "range", IPCIDR: "192.0.2.1/24", ListType: "blacklist"},
		{ID: "expired", IPCIDR: "192.0.2.2", ListType: "whitelist", ExpiresAt: &before},
		{ID: "allowed", IPCIDR: "192.0.2.3", ListType: "whitelist", ExpiresAt: &after},
		{ID: "expired-more-specific", IPCIDR: "192.0.2.4", ListType: "blacklist", ExpiresAt: &before},
		{ID: "v6", IPCIDR: "2001:db8::/32", ListType: "blacklist"},
		{ID: "mapped", IPCIDR: "::ffff:198.51.100.0/120", ListType: "blacklist"},
	}
	if err := f.Reload(rules); err != nil {
		t.Fatal(err)
	}
	after = before // published snapshot must not alias caller-owned state
	rules[0].ID = "edited"
	for ip, want := range map[string]string{
		"192.0.2.2": "range", "192.0.2.3": "allowed", "192.0.2.4": "range", "::ffff:192.0.2.5": "range", "198.51.100.33": "mapped", "2001:db8::beef": "v6", "2001:db9::1": "", "not-an-ip": "",
	} {
		got, ok := f.Match(ip)
		if got.ID != want || ok != (want != "") {
			t.Errorf("%q: got %q,%v want %q", ip, got.ID, ok, want)
		}
	}
	for _, bad := range []model.IPRule{{IPCIDR: "198.51.100.1", ListType: "bad"}, {IPCIDR: "abcd", ListType: "blacklist"}} {
		if err := f.Reload([]model.IPRule{bad}); err == nil {
			t.Fatal("accepted malformed rule")
		}
	}
	if r, _ := f.Match("192.0.2.1"); r.ID != "range" {
		t.Fatal("failed reload changed live policy")
	}
	if err := f.Reload(nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.Match("192.0.2.1"); ok {
		t.Fatal("stale rule")
	}
}

func TestConcurrentMatchAndReload(t *testing.T) {
	var f Filter
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Go(func() {
			for j := 0; j < 100; j++ {
				if i%2 == 0 {
					if err := f.Reload([]model.IPRule{{IPCIDR: "::/0", ListType: "blacklist"}}); err != nil {
						t.Error(err)
					}
				} else {
					f.Match("::1")
				}
			}
		})
	}
	wg.Wait()
}

func TestScopedRules(t *testing.T) {
	var f Filter
	if err := f.Reload([]model.IPRule{
		{ID: "global", IPCIDR: "8.8.8.0/24", ListType: "blacklist"},
		{ID: "local", IPCIDR: "8.8.8.8", ListType: "whitelist", SiteID: "a"},
		{ID: "other", IPCIDR: "1.1.1.1", ListType: "blacklist", SiteID: "b"},
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ site, ip, want string }{{"a", "8.8.8.8", "local"}, {"b", "8.8.8.8", "global"}, {"a", "1.1.1.1", ""}, {"b", "1.1.1.1", "other"}} {
		if got := f.Detect(model.Site{ID: tc.site}, nil, tc.ip, nil); got.RuleID != tc.want {
			t.Fatal(tc, got)
		}
	}
	if r, _ := f.Match("8.8.8.8"); r.ID != "global" {
		t.Fatal(r)
	}
}
