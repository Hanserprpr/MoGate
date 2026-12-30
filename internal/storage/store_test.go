package storage

import (
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"mogate/internal/model"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func openStore(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := Open(dir)
	check(t, err)
	t.Cleanup(func() { check(t, s.Close()) })
	return s
}

func checkPragmas(t *testing.T, s *Store) {
	t.Helper()
	for range 4 {
		conn, err := s.db.Conn(t.Context())
		check(t, err)
		defer conn.Close()
		for pragma, want := range map[string]string{"journal_mode": "wal", "synchronous": "1", "busy_timeout": "5000"} {
			var got string
			check(t, conn.QueryRowContext(t.Context(), "PRAGMA "+pragma).Scan(&got))
			if got != want {
				t.Errorf("%s=%q, want %q", pragma, got, want)
			}
		}
	}
}

func TestFirstRunAndReopen(t *testing.T) {
	t.Setenv("MOGATE_ADMIN_PASSWORD", "")
	dir := filepath.Join(t.TempDir(), "测试 ? #")
	s := openStore(t, dir)
	if !s.FirstRun || s.SizeMB() <= 0 {
		t.Fatal("missing initial database")
	}
	checkPragmas(t, s)
	user, err := s.User("admin")
	check(t, err)
	check(t, bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(s.InitialPassword)))
	sites, err := s.Sites()
	check(t, err)
	if len(sites) != 1 {
		t.Fatal(sites)
	}
	site := sites[0]
	if site.Name != "默认演示站点" || site.ListenPort != 8080 || site.Mode != "protect" || site.Upstream != "http://127.0.0.1:9443/internal/echo" || !site.Enabled ||
		!slices.Equal(site.Domains, []string{"localhost", "127.0.0.1", "demo.local"}) || site.Engines != (model.Engines{Coraza: true, Semantic: true, CC: true}) {
		t.Fatal(site)
	}
	groups, err := s.Groups()
	check(t, err)
	if len(groups) != 10 {
		t.Fatal(groups)
	}
	for _, name := range []string{"cc", "coraza", "semantic", "crowdsec", "openappsec"} {
		var cfg map[string]any
		check(t, s.Engine(name, &cfg))
		if cfg["enabled"] != (name == "cc" || name == "coraza" || name == "semantic") {
			t.Error(name, cfg)
		}
	}
	settings, err := s.Settings()
	check(t, err)
	if settings.LogRetentionDays != 30 || settings.BlockPageTitle == "" {
		t.Fatal(settings)
	}
	secret, err := s.JWTSecret()
	check(t, err)
	if len(secret) < 32 {
		t.Fatal("short key")
	}
	check(t, s.DeleteSite(site.ID))
	if !errors.Is(s.DeleteSite(site.ID), ErrNotFound) {
		t.Fatal("deleting unknown site should fail")
	}
	check(t, s.UpdatePassword(user, "changed"))
	settings.BlockPageTitle = "test"
	check(t, s.SaveSettings(settings))
	check(t, s.Close())

	reopened := openStore(t, dir)
	sites, err = reopened.Sites()
	check(t, err)
	if reopened.FirstRun || len(sites) != 0 {
		t.Fatal("recreated demo site")
	}
	saved, err := reopened.JWTSecret()
	check(t, err)
	if saved != secret {
		t.Fatal("changed signing key")
	}
	user, err = reopened.User("admin")
	check(t, err)
	if user.PasswordHash != "changed" || user.MustChangePassword || reopened.InitialPassword != "" {
		t.Fatal("reset admin password")
	}
	settings, err = reopened.Settings()
	check(t, err)
	if settings.BlockPageTitle != "test" {
		t.Fatal("lost settings")
	}
}

func TestEventDetailFiltersAndOverview(t *testing.T) {
	s := openStore(t, t.TempDir())
	now := time.Now().UTC()
	base := model.AttackEvent{
		ID: "evt-1", RepeatCount: 1, Timestamp: now, SiteID: "site-1", SiteName: "demo", ClientIP: "192.0.2.1", Country: "CN",
		Method: "POST", Host: "localhost:8080", URI: "/login?x=1", Engine: "coraza", AttackType: "SQLi", RuleID: "942100",
		RuleMsg: "test", Action: "blocked", StatusCode: 403, LatencyMS: 1.75, UserAgent: "browser", MatchedPayload: "X%_",
		Headers: map[string]string{"Test": "1"}, RequestBody: "plain", RawRequest: "POST /login HTTP/1.1",
	}
	if !s.Enqueue(base) {
		t.Fatal("first event dropped")
	}
	got, err := s.Event(base.ID)
	check(t, err)
	if !reflect.DeepEqual(base, got) {
		t.Fatalf("got %#v", got)
	}
	older := base
	older.ID = "evt-2"
	older.Action = "observed"
	older.Timestamp = now.Add(-time.Second)
	older.URI = "/login?x=2"
	older.MatchedPayload = "xyz"
	s.Enqueue(older)
	stale := base
	stale.ID = "evt-3"
	stale.Timestamp = now.Add(-31 * 24 * time.Hour)
	s.Enqueue(stale)
	s.Record("site-1", true, time.Millisecond)
	s.Record("site-1", false, 3*time.Millisecond)
	check(t, s.Flush())
	check(t, s.SaveIPRule(model.IPRule{ID: "rule-1", ListType: "blacklist", IPCIDR: "192.0.2.0/24"}))
	past := now.Add(-time.Minute)
	check(t, s.SaveIPRule(model.IPRule{ID: "expired", ListType: "blacklist", IPCIDR: "192.0.2.2", ExpiresAt: &past}))
	page, err := s.Events(model.EventFilter{Page: 1, PageSize: 1, Engine: base.Engine, AttackType: base.AttackType, Action: base.Action, IP: base.ClientIP,
		SiteID: base.SiteID, Q: "x%_", Start: now, End: now})
	check(t, err)
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].ID != base.ID || page.Items[0].RawRequest != "" {
		t.Fatal(page)
	}
	page, err = s.Events(model.EventFilter{Page: 2, PageSize: 1})
	check(t, err)
	if page.Total != 3 || len(page.Items) != 1 || page.Items[0].ID != older.ID {
		t.Fatal(page)
	}
	page, err = s.Events(model.EventFilter{Q: "%'"})
	check(t, err)
	if page.Total != 0 || page.Items == nil {
		t.Fatal(page)
	}
	o, err := s.Overview(now.Add(-time.Hour))
	check(t, err)
	if o.KPI.MinuteAt.IsZero() || o.KPI != (model.KPI{MinuteAt: o.KPI.MinuteAt, TotalRequests: 2, BlockedRequests: 1, UniqueAttackIPs: 1, ActiveBans: 1, BlockRate: 50, AvgLatencyMS: 2}) ||
		len(o.TopIPs) != 1 || !o.TopIPs[0].Banned || !o.TopIPs[0].LastSeen.Equal(now) || len(o.TopPaths) != 1 || o.TopPaths[0].Path != "/login" || o.TopPaths[0].Count != 2 ||
		len(o.Timeline) == 0 || len(o.AttackTypes) != 1 || o.AttackTypes[0].Count != 2 || len(o.EngineBreakdown) != 1 || len(o.GeoDistribution) != 1 {
		t.Fatalf("%+v", o)
	}
	sites, err := s.Sites()
	check(t, err)
	if sites[0].Requests24h != 2 || sites[0].Blocked24h != 1 {
		t.Fatal(sites)
	}
	groups, err := s.Groups()
	check(t, err)
	if groups[0].Hits24h != 2 {
		t.Fatal(groups)
	}
	check(t, s.prune(now))
	if _, err = s.Event(stale.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestConcurrentBatchShutdown(t *testing.T) {
	dir := t.TempDir()
	s := openStore(t, dir)
	if cap(s.events) != 4096 {
		t.Fatal("unexpected queue capacity")
	}
	const workers = 8
	const each = 121
	var wg sync.WaitGroup
	for i := range workers {
		wg.Go(func() {
			for j := range each {
				s.Record("site-1", j%2 == 0, time.Millisecond)
				if !s.Enqueue(model.AttackEvent{ID: fmt.Sprintf("%d-%d", i, j)}) {
					t.Error("event dropped")
				}
			}
		})
	}
	wg.Wait()
	check(t, s.Close())
	if s.Enqueue(model.AttackEvent{ID: "late"}) {
		t.Fatal("writer accepted event after close")
	}
	if s.Flush() == nil {
		t.Fatal("flush on a closed writer")
	}
	reopened := openStore(t, dir)
	page, err := reopened.Events(model.EventFilter{})
	check(t, err)
	sites, err := reopened.Sites()
	check(t, err)
	if page.Total != workers*each || sites[0].Requests24h != workers*each || sites[0].Blocked24h != workers*((each+1)/2) {
		t.Fatal(page.Total, sites)
	}
}

func TestSaturatedQueueAndPeriodicFlush(t *testing.T) {
	queue := &Store{events: make(chan model.AttackEvent, 1)}
	e := model.AttackEvent{ID: "event"}
	if !queue.Enqueue(e) || queue.Enqueue(e) {
		t.Fatal("queue should reject excess events")
	}
	s := openStore(t, t.TempDir())
	s.Enqueue(e)
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		page, err := s.Events(model.EventFilter{})
		check(t, err)
		if page.Total == 1 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("scheduled write did not run")
}

func TestRetryRestoresBatchAndCounters(t *testing.T) {
	s := openStore(t, t.TempDir())
	_, err := s.db.Exec(`CREATE TRIGGER simulate_failure BEFORE INSERT ON metric_buckets
        BEGIN SELECT RAISE(ABORT,'test write failure'); END`)
	check(t, err)
	s.Record("site-1", true, time.Millisecond)
	s.Enqueue(model.AttackEvent{ID: "before-retry"})
	if err = s.Flush(); err == nil {
		t.Fatal("flush did not return the transaction failure")
	}
	page, err := s.Events(model.EventFilter{})
	check(t, err)
	if page.Total != 0 {
		t.Fatal("part of the failed transaction was persisted")
	}
	_, err = s.db.Exec("DROP TRIGGER simulate_failure")
	check(t, err)
	s.Record("site-1", false, time.Millisecond)
	check(t, s.Flush())
	page, err = s.Events(model.EventFilter{})
	check(t, err)
	sites, err := s.Sites()
	check(t, err)
	if page.Total != 1 || sites[0].Requests24h != 2 || sites[0].Blocked24h != 1 {
		t.Fatal(page, sites)
	}
}

func TestRuleRoundTrips(t *testing.T) {
	s := openStore(t, t.TempDir())
	cc := model.CCRule{ID: "cc-1", SiteID: "site-1", Enabled: true, PathPattern: "/foo/*", MaxRequests: 30, WindowSeconds: 10, BanSeconds: 30, Action: "block"}
	custom := model.CustomRule{ID: "custom-1", Action: "observe", Conditions: []model.Condition{{Field: "uri", Value: "/test", Operator: "eq"}}}
	check(t, s.SaveCCRule(cc))
	check(t, s.SaveCustomRule(custom))
	custom.Enabled = true
	check(t, s.SaveCustomRule(custom))
	ccList, err := s.CCRules()
	check(t, err)
	rules, err := s.CustomRules()
	check(t, err)
	if !reflect.DeepEqual(ccList, []model.CCRule{cc}) || !reflect.DeepEqual(rules, []model.CustomRule{custom}) {
		t.Fatal(ccList, rules)
	}
	check(t, s.DeleteCCRule(cc.ID))
	check(t, s.DeleteCustomRule(custom.ID))
	ccList, err = s.CCRules()
	check(t, err)
	rules, err = s.CustomRules()
	check(t, err)
	if ccList == nil || rules == nil || len(ccList)+len(rules) != 0 {
		t.Fatal("expected empty arrays")
	}
}

func TestMinuteQPSScope(t *testing.T) {
	s := openStore(t, t.TempDir())
	now := time.Now().UTC().Truncate(time.Minute)
	for i, n := range []int{600, 3, 120} {
		_, err := s.db.Exec("INSERT INTO metric_buckets(minute,site_id,requests,blocked,latency_ns) VALUES(?,?,?,0,0)", now.Add(-time.Duration(i)*time.Minute).Unix(), "site-1", n)
		check(t, err)
	}
	o, err := s.Overview(now.Add(-time.Hour))
	check(t, err)
	if !o.KPI.MinuteAt.Equal(now.Add(-time.Minute)) || o.KPI.MinuteQPS != .05 || o.KPI.PeakMinuteQPS != 2 {
		t.Fatal(o.KPI)
	}
}
