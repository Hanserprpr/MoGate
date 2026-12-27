package coraza

import (
	"sync"
	"testing"

	"mogate/internal/model"
)

func TestOverrideFingerprintAndEnforcement(t *testing.T) {
	a, b := site, site
	a.ID, b.ID = "a", "b"
	a.Enabled, b.Enabled = true, true
	a.CRSOverride = model.CRSOverride{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5, DisabledGroups: []string{"sqli", "rce"}}
	b.CRSOverride = a.CRSOverride
	b.CRSOverride.DisabledGroups = []string{"rce", "sqli", "rce"}
	var adapter Adapter
	if err := adapter.Reload(config, nil, a, b); err != nil {
		t.Fatal(err)
	}
	s := adapter.current.Load()
	left, err := s.forSite(a)
	if err != nil {
		t.Fatal(err)
	}
	right, err := s.forSite(b)
	if err != nil || left == s.rules || left != right || left.waf != right.waf {
		t.Fatalf("different effective instances for equivalent overrides: %v", err)
	}
	equivalent := a
	equivalent.CRSOverride.DisabledGroups = nil
	if got, err := s.forSite(equivalent); err != nil || got != s.rules {
		t.Fatalf("override matching global did not reuse it: %v", err)
	}
	if v := adapter.Detect(a, query("1 OR 2=2"), client, nil); v.Action != "" {
		t.Fatal("disabled group triggered", v)
	}
	if v := adapter.Detect(site, query("1 OR 2=2"), client, nil); v.AttackType != "SQLi" {
		t.Fatal("override leaked to global", v)
	}
	if v := adapter.Detect(b, query("<script>/* mogate */</script>"), client, nil); v.AttackType != "XSS" {
		t.Fatal("lost independent group", v)
	}
	for _, invalid := range []model.CRSOverride{
		{Enabled: true, ParanoiaLevel: 5, AnomalyThreshold: 5},
		{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: -1},
		{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5, DisabledGroups: []string{"missing"}},
	} {
		a.CRSOverride = invalid
		if err := adapter.Reload(config, nil, a); err == nil || adapter.current.Load() != s {
			t.Fatal("invalid override changed snapshot", invalid)
		}
	}
}

func TestConcurrentOverrideCacheAcrossSnapshots(t *testing.T) {
	const n = 6
	var results [n]*compiled
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			var a Adapter
			c := site
			c.CRSOverride = model.CRSOverride{Enabled: true, ParanoiaLevel: 2, AnomalyThreshold: 8, DisabledGroups: []string{"java"}}
			// Same effective group set via either global or site configuration.
			var groups []model.CorazaGroup
			if i%2 == 0 {
				groups = []model.CorazaGroup{{ID: "java"}}
				c.CRSOverride.DisabledGroups = nil
			}
			if err := a.Reload(config, groups); err != nil {
				t.Error(err)
				return
			}
			got, err := a.current.Load().forSite(c)
			if err != nil || got == a.current.Load().rules {
				t.Errorf("wrong override instance: %v", err)
			}
			results[i] = got
		})
	}
	wg.Wait()
	for _, got := range results {
		if got == nil || got != results[0] {
			t.Fatal("duplicate build for a shared fingerprint")
		}
	}
}
