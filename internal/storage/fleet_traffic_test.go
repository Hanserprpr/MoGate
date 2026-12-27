package storage

import (
	"errors"
	"math"
	"sync"
	"testing"
	"time"

	"mogate/internal/model"
)

func registerTrafficNode(t *testing.T, s *Store, id string, now time.Time) {
	t.Helper()
	check(t, s.CreateFleetJoinToken(model.FleetJoinToken{ID: id, TokenHash: id, ExpiresAt: now.Add(time.Hour)}))
	_, err := s.ConsumeFleetJoinToken(id, now, model.FleetNode{ID: id, TokenHash: id})
	check(t, err)
}

func TestFleetTrafficPersistence(t *testing.T) {
	dir := t.TempDir()
	s := openStore(t, dir)
	now := time.Now().UTC()
	for _, id := range []string{"one", "two"} {
		registerTrafficNode(t, s, id, now)
	}
	check(t, s.SaveSite(model.Site{ID: "shared", NodeID: "*"}))
	// Simulate a v11 installation first opened by a pre-monitoring binary.
	_, err := s.db.Exec("DROP TRIGGER fleet_traffic_revoke;DROP TABLE fleet_traffic_state;DROP TABLE fleet_traffic")
	check(t, err)
	check(t, s.Close())
	s = openStore(t, dir)
	var version int
	check(t, s.db.QueryRow("PRAGMA user_version").Scan(&version))
	if version != 11 {
		t.Fatal("configuration schema changed", version)
	}
	base := model.FleetTrafficBucket{SiteID: "shared", Minute: minuteOf(now), Requests: 13, Blocked: 3, LatencyNS: 90}
	page := model.FleetTrafficReport{Revision: 1, Buckets: []model.FleetTrafficBucket{base}}
	check(t, s.SaveFleetTraffic("one", page, now))
	check(t, s.SaveFleetTraffic("one", page, now))
	var n int
	check(t, s.db.QueryRow("SELECT COUNT(*) FROM fleet_traffic_state").Scan(&n))
	if n != 0 {
		t.Fatal("partial upload marked fresh")
	}
	full := model.FleetTrafficReport{Revision: 1, Complete: true}
	check(t, s.SaveFleetTraffic("two", full, now))
	full.Buckets = []model.FleetTrafficBucket{base}
	check(t, s.SaveFleetTraffic("two", full, now))
	var wg sync.WaitGroup
	for i := int64(1); i <= 8; i++ {
		wg.Go(func() {
			b := base
			b.Requests += i
			b.Blocked += i
			b.LatencyNS += i
			err := s.SaveFleetTraffic("one", model.FleetTrafficReport{Revision: 1, Complete: true, Buckets: []model.FleetTrafficBucket{b}}, now.Add(time.Duration(i)*time.Second))
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	check(t, s.SaveFleetTraffic("one", full, now))
	check(t, s.Close())
	s = openStore(t, dir)
	var req, blocked, latency, seen int64
	check(t, s.db.QueryRow(`SELECT requests,blocked,latency_ns,reported_at FROM fleet_traffic JOIN fleet_traffic_state USING(node_id) WHERE node_id='one'`).Scan(&req, &blocked, &latency, &seen))
	if req != 21 || blocked != 11 || latency != 98 || seen != now.Add(8*time.Second).UnixNano() {
		t.Fatal(req, blocked, latency, seen)
	}
	check(t, s.DeleteFleetNode("one"))
	if err := s.SaveFleetTraffic("one", full, now); !errors.Is(err, ErrInvalidFleetTraffic) {
		t.Fatal("revoked node", err)
	}
	check(t, s.db.QueryRow("SELECT COUNT(*),SUM(requests) FROM fleet_traffic").Scan(&n, &req))
	if n != 1 || req != 13 {
		t.Fatal("revocation crossed node boundary", n, req)
	}
	check(t, s.db.QueryRow("SELECT COUNT(*) FROM fleet_traffic_state").Scan(&n))
	if n != 1 {
		t.Fatal("orphaned node status")
	}
}

func TestFleetTrafficValidation(t *testing.T) {
	s := openStore(t, t.TempDir())
	now := time.Now().UTC()
	registerTrafficNode(t, s, "one", now)
	check(t, s.SaveSite(model.Site{ID: "valid", NodeID: "one"}))
	check(t, s.SaveSite(model.Site{ID: "other", NodeID: "elsewhere"}))
	b := model.FleetTrafficBucket{SiteID: "valid", Minute: minuteOf(now), Requests: 1, Blocked: 1, LatencyNS: 100}
	reject := func(report model.FleetTrafficReport) {
		t.Helper()
		if err := s.SaveFleetTraffic("one", report, now); !errors.Is(err, ErrInvalidFleetTraffic) {
			t.Fatal("accepted invalid report", err)
		}
	}
	reject(model.FleetTrafficReport{Revision: 1})
	reject(model.FleetTrafficReport{Revision: 1, Complete: true, Buckets: make([]model.FleetTrafficBucket, 513)})
	for _, change := range []func(*model.FleetTrafficBucket){
		func(v *model.FleetTrafficBucket) { v.SiteID = "site-1" },
		func(v *model.FleetTrafficBucket) { v.SiteID = "other" },
		func(v *model.FleetTrafficBucket) { v.SiteID = "unknown" },
		func(v *model.FleetTrafficBucket) { v.Minute++ },
		func(v *model.FleetTrafficBucket) { v.Minute += 120 },
		func(v *model.FleetTrafficBucket) { v.Requests = math.MaxInt64 },
		func(v *model.FleetTrafficBucket) { v.Blocked++ },
		func(v *model.FleetTrafficBucket) { v.Blocked = -1 },
		func(v *model.FleetTrafficBucket) { v.LatencyNS = math.MaxInt64 },
		func(v *model.FleetTrafficBucket) { v.LatencyNS = -1 },
	} {
		bad := b
		change(&bad)
		reject(model.FleetTrafficReport{Revision: 1, Complete: true, Buckets: []model.FleetTrafficBucket{b, bad}})
	}
	_, err := s.BumpPolicyRevision()
	check(t, err)
	reject(model.FleetTrafficReport{Revision: 1, Complete: true, Buckets: []model.FleetTrafficBucket{b}})
	var n int
	check(t, s.db.QueryRow("SELECT (SELECT COUNT(*) FROM fleet_traffic)+(SELECT COUNT(*) FROM fleet_traffic_state)").Scan(&n))
	if n != 0 {
		t.Fatal("failed upload partly committed")
	}
}

func TestFleetTrafficRetention(t *testing.T) {
	s := openStore(t, t.TempDir())
	now := time.Now().UTC()
	registerTrafficNode(t, s, "one", now)
	check(t, s.SaveSite(model.Site{ID: "valid", NodeID: "one"}))
	var rows []model.FleetTrafficBucket
	for _, age := range []int{0, 3, 6, 7, 8} {
		rows = append(rows, model.FleetTrafficBucket{SiteID: "valid", Minute: minuteOf(now.Add(-time.Duration(age) * 24 * time.Hour)), Requests: 1})
	}
	report := model.FleetTrafficReport{Revision: 1, Complete: true, Buckets: rows}
	count := func(want int) {
		t.Helper()
		var got int
		check(t, s.db.QueryRow("SELECT COUNT(*) FROM fleet_traffic").Scan(&got))
		if got != want {
			t.Fatal(got, want)
		}
	}
	check(t, s.SaveFleetTraffic("one", report, now))
	count(4)
	check(t, s.prune(now.Add(time.Minute)))
	count(3)
	settings, err := s.Settings()
	check(t, err)
	settings.LogRetentionDays = 2
	check(t, s.SaveSettings(settings))
	check(t, s.prune(now))
	count(1)
	check(t, s.SaveFleetTraffic("one", report, now))
	count(1)
}

func TestFleetTrafficFreshness(t *testing.T) {
	s := openStore(t, t.TempDir())
	now := time.Now()
	registerTrafficNode(t, s, "edge", now)
	check(t, s.SaveSite(model.Site{ID: "remote", NodeID: "edge"}))
	_, err := s.UpdateFleetNodeHeartbeat("edge", "", model.FleetHeartbeatRequest{QPS: 8}, now)
	check(t, err)
	assertState := func(want string) {
		t.Helper()
		view, err := s.OverviewForNode(now.Add(-time.Hour), "edge")
		check(t, err)
		if view.TrafficState != want {
			t.Fatalf("overview %s, want %s", view.TrafficState, want)
		}
		sites, err := s.SitesWithTraffic("")
		check(t, err)
		for _, site := range sites {
			if site.ID == "remote" {
				if site.TrafficState != want {
					t.Fatalf("site %s, want %s", site.TrafficState, want)
				}
				return
			}
		}
		t.Fatal("no remote site")
	}
	report := model.FleetTrafficReport{Revision: 1, Complete: true}
	check(t, s.SaveFleetTraffic("edge", report, now.Add(-time.Minute)))
	assertState("unavailable")
	check(t, s.SaveFleetTraffic("edge", report, now))
	assertState("ready")
	report.Revision, err = s.BumpPolicyRevision()
	check(t, err)
	assertState("unavailable")
	check(t, s.SaveFleetTraffic("edge", report, now))
	assertState("ready")
}
