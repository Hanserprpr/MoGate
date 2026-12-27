package storage

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestReplaceConfigAtomicAndPreservesLocalData(t *testing.T) {
	s := openStore(t, t.TempDir())
	secret, err := s.JWTSecret()
	check(t, err)
	user, err := s.User("admin")
	check(t, err)
	check(t, s.SaveIPRule(model.IPRule{ID: "old", IPCIDR: "127.0.0.1", ListType: "whitelist"}))
	_, err = s.db.Exec(`INSERT INTO audit_logs VALUES ('aud-1',1,'admin','127.0.0.1','login','','','success')`)
	check(t, err)
	s.Record("site-1", true, time.Millisecond)
	if !s.Enqueue(model.AttackEvent{ID: "evt-1", SiteID: "site-1", Timestamp: time.Now().UTC(), ClientIP: "127.0.0.1"}) {
		t.Fatal("event dropped")
	}
	check(t, s.Flush())
	p := model.Policy{
		Sites:       []model.Site{{ID: "new", Upstream: "http://127.0.0.1:9000", Requests24h: 100}},
		IPRules:     []model.IPRule{{ID: "ip", IPCIDR: "192.0.2.1", ListType: "blacklist", SiteID: "new"}},
		CCRules:     []model.CCRule{{ID: "cc", SiteID: "new"}},
		CustomRules: []model.CustomRule{{ID: "custom", SiteID: "new"}},
		Groups:      []model.CorazaGroup{{ID: "sqli", Enabled: true, Hits24h: 100}},
		Coraza:      model.CorazaConfig{Enabled: true, ParanoiaLevel: 2, AnomalyThreshold: 7},
		CrowdSec:    model.CrowdSecConfig{APIKey: "replacement"},
		OpenAppSec:  model.OpenAppSecConfig{Mode: "prevent", ModelTier: "basic"},
		CC:          model.CCConfig{Enabled: false},
		Geo:         model.GeoRuleConfig{Enabled: true, Countries: []string{"CN"}, Mode: "whitelist", Action: "block"},
	}
	cfg := model.Settings{LogRetentionDays: 14, RealIPMode: "xff"}
	// Fail on the last write, after every table has already changed in the transaction.
	_, err = s.db.Exec(`CREATE TRIGGER reject_import BEFORE UPDATE ON system_settings
		WHEN NEW.id = 'settings' BEGIN SELECT RAISE(ABORT, 'injected failure'); END`)
	check(t, err)
	if err := s.ReplaceConfig(p, cfg); err == nil || !strings.Contains(err.Error(), "injected failure") {
		t.Fatalf("missing injected failure: %v", err)
	}
	if _, err := s.Site("new"); !errors.Is(err, ErrNotFound) {
		t.Fatal("partial import persisted", err)
	}
	_, err = s.Site("site-1")
	check(t, err)
	oldRules, err := s.IPRules()
	check(t, err)
	var prior model.CorazaConfig
	check(t, s.Engine("coraza", &prior))
	if len(oldRules) != 1 || oldRules[0].ID != "old" || prior.ParanoiaLevel != 1 {
		t.Fatal("old configuration lost on rollback")
	}

	_, err = s.db.Exec("DROP TRIGGER reject_import")
	check(t, err)
	check(t, s.ReplaceConfig(p, cfg))
	if _, err := s.Site("site-1"); !errors.Is(err, ErrNotFound) {
		t.Fatal("old site not replaced", err)
	}
	newSite, err := s.Site("new")
	check(t, err)
	if newSite.Requests24h != 0 || len(newSite.Upstreams) != 1 {
		t.Fatal("site did not go through saveSite normalization")
	}
	gotSettings, err := s.Settings()
	check(t, err)
	if gotSettings.RealIPMode != "xff" || gotSettings.LogRetentionDays != 14 {
		t.Fatal("settings not replaced")
	}
	newIP, err := s.IPRules()
	check(t, err)
	newCC, err := s.CCRules()
	check(t, err)
	custom, err := s.CustomRules()
	check(t, err)
	groups, err := s.Groups()
	check(t, err)
	if !reflect.DeepEqual(newIP, p.IPRules) || !reflect.DeepEqual(newCC, p.CCRules) || !reflect.DeepEqual(custom, p.CustomRules) ||
		len(groups) != 1 || groups[0].ID != "sqli" || groups[0].Hits24h != 0 {
		t.Fatal("rule sets not replaced")
	}
	for id, want := range map[string]any{"coraza": p.Coraza, "crowdsec": p.CrowdSec, "openappsec": p.OpenAppSec, "cc": p.CC, "geo": p.Geo} {
		got := reflect.New(reflect.TypeOf(want))
		check(t, s.Engine(id, got.Interface()))
		if !reflect.DeepEqual(got.Elem().Interface(), want) {
			t.Fatalf("engine %s not replaced", id)
		}
	}
	gotSecret, err := s.JWTSecret()
	check(t, err)
	gotUser, err := s.User("admin")
	check(t, err)
	if user != gotUser || gotSecret != secret {
		t.Fatal("local identity changed")
	}
	for _, table := range []string{"audit_logs", "metric_buckets", "attack_events"} {
		var n int
		check(t, s.db.QueryRow("SELECT count(*) FROM "+table).Scan(&n))
		if n != 1 {
			t.Fatalf("lost rows in %s", table)
		}
	}
}
