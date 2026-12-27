package storage

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestFloodAggregation(t *testing.T) {
	s := openStore(t, t.TempDir())
	now := time.Now().UTC()
	base := model.AttackEvent{Timestamp: now, SiteID: "site-1", ClientIP: "192.0.2.1", Engine: "coraza", Action: "blocked", RuleID: "942100", Country: "CN", URI: "/login", AttackType: "SQLi", LatencyMS: 1.5, JA3Hash: "ja3", JA4: "ja4", BotFingerprint: "bot"}
	var wg sync.WaitGroup
	for n := range 50 {
		wg.Go(func() {
			e := base
			e.ID = fmt.Sprintf("hit-%d", n)
			s.Record(base.SiteID, true, time.Millisecond)
			if !s.EnqueueLive(&e) {
				t.Error("dropped")
			}
		})
	}
	wg.Wait()
	check(t, s.Flush())
	page, err := s.Events(model.EventFilter{})
	check(t, err)
	if page.Total != 1 || page.Items[0].RepeatCount != 50 {
		t.Fatal(page)
	}
	a := page.Items[0].Summary()
	if a.JA3Hash != "ja3" || a.JA4 != "ja4" || a.BotFingerprint != "bot" || a.RepeatCount != 50 {
		t.Fatal(a)
	}
	since := now.Add(-time.Hour)
	overview, err := s.Overview(since)
	check(t, err)
	if overview.KPI.BlockedRequests != 50 || overview.KPI.TotalRequests != 50 || overview.TopIPs[0].Count != 50 || overview.GeoDistribution[0].Count != 50 || overview.TopPaths[0].Count != 50 || overview.AttackTypes[0].Count != 50 || overview.EngineBreakdown[0].Count != 50 {
		t.Fatal(overview)
	}
	engines, err := s.EngineStats(since)
	check(t, err)
	groups, err := s.Groups()
	check(t, err)
	if engines["coraza"].Hits24h != 50 || engines["coraza"].AvgLatencyMS != 1.5 || groups[0].Hits24h != 50 {
		t.Fatal(engines, groups)
	}
	e := base
	e.URI = "/different-uri"
	if !s.EnqueueLive(&e) || e.ID != a.ID || e.RepeatCount != 51 {
		t.Fatal("lost aggregation after flush")
	}
	check(t, s.Flush())
	event, err := s.Event(a.ID)
	check(t, err)
	if event.RepeatCount != 51 || event.URI != base.URI {
		t.Fatal(event)
	}
	for _, update := range []func(*model.AttackEvent){
		func(e *model.AttackEvent) { e.SiteID = "site-2" },
		func(e *model.AttackEvent) { e.ClientIP = "192.0.2.2" },
		func(e *model.AttackEvent) { e.Engine = "custom" },
		func(e *model.AttackEvent) { e.RuleID = "942110" },
		func(e *model.AttackEvent) { e.Action = "observed" },
		func(e *model.AttackEvent) { e.Timestamp = now.Add(11 * time.Second) },
	} {
		e := base
		update(&e)
		if !s.Enqueue(e) {
			t.Fatal("dropped")
		}
	}
	check(t, s.Flush())
	page, err = s.Events(model.EventFilter{})
	check(t, err)
	if page.Total != 7 {
		t.Fatal(page)
	}
	cfg, err := s.Settings()
	check(t, err)
	cfg.EventAggregateWindowSec = 1
	check(t, s.SaveSettings(cfg))
	s.Enqueue(base)
	base.Timestamp = now.Add(2 * time.Second)
	s.Enqueue(base)
	check(t, s.Flush())
	page, err = s.Events(model.EventFilter{})
	check(t, err)
	if page.Total != 9 {
		t.Fatal("new window did not apply")
	}
}

func TestFloodWriteVolume(t *testing.T) {
	s := openStore(t, t.TempDir())
	_, err := s.db.Exec(`CREATE TABLE write_counts (n INTEGER);
 INSERT INTO write_counts VALUES(0);
 CREATE TRIGGER count_insert AFTER INSERT ON attack_events BEGIN UPDATE write_counts SET n=n+1; END;
 CREATE TRIGGER count_update AFTER UPDATE ON attack_events BEGIN UPDATE write_counts SET n=n+1; END;`)
	check(t, err)
	const hits = 10000
	for range hits {
		if !s.Enqueue(model.AttackEvent{SiteID: "test", ClientIP: "192.0.2.1", Engine: "custom", RuleID: "1", Action: "blocked"}) {
			t.Fatal("dropped flood event")
		}
	}
	check(t, s.Flush())
	var writes, rows, total int
	check(t, s.db.QueryRow("SELECT n FROM write_counts").Scan(&writes))
	check(t, s.db.QueryRow("SELECT COUNT(*), SUM(repeat_count) FROM attack_events").Scan(&rows, &total))
	if rows != 1 || total != hits || writes > hits/100 {
		t.Fatalf("rows=%d total=%d writes=%d", rows, total, writes)
	}
	t.Logf("%d hits, %d stored row, %d attack_events INSERT/UPDATE operations", total, rows, writes)
}
