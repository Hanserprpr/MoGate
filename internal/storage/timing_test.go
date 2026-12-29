package storage

import (
	"errors"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestTimingBins(t *testing.T) {
	for d := time.Nanosecond; d < 7*24*time.Hour; d += max(time.Nanosecond, d/100) {
		upper := time.Duration(binMS(timingBin(d))*1e6 + .5)
		if upper < d || upper > d+d/16+time.Microsecond {
			t.Fatalf("%v -> %v", d, upper)
		}
	}
}

func TestTimingAcrossFleet(t *testing.T) {
	now := time.Now().UTC()
	start := now.Add(-time.Hour)
	edge := openStore(t, t.TempDir())
	check(t, edge.SaveSite(model.Site{ID: "site"}))
	edge.Record("site", false, 22*time.Second) // Before the upgrade
	check(t, edge.Flush())
	prev, err := edge.Overview(start)
	check(t, err)
	if prev.Timing != nil {
		t.Fatal("invented data for legacy page")
	}
	for i := 0; i < 2; i++ {
		for range 45 {
			edge.RecordTiming("site", false, model.RequestTiming{Total: 2 * time.Millisecond, WAFMeasured: true, WAF: 100 * time.Microsecond, OriginMeasured: true, Origin: time.Millisecond})
		}
		check(t, edge.Flush())
	}
	for _, kind := range []string{"websocket", "sse", "long_poll"} {
		edge.RecordTiming("site", false, model.RequestTiming{Total: 25 * time.Second, Kind: kind, WAFMeasured: true, WAF: time.Second, OriginMeasured: true, Origin: 2 * time.Second, Status: 499})
	}
	check(t, edge.Flush())
	page, err := edge.LocalTrafficPage(t.Context(), minuteOf(start), minuteOf(time.Now())+60, "", 100)
	check(t, err)
	hubDir := t.TempDir()
	hub := openStore(t, hubDir)
	registerTrafficNode(t, hub, "edge", now)
	check(t, hub.SaveSite(model.Site{ID: "site", NodeID: "*"}))
	_, err = hub.UpdateFleetNodeHeartbeat("edge", "", model.FleetHeartbeatRequest{AppliedRevision: 1}, now)
	check(t, err)
	report := model.FleetTrafficReport{Revision: 1, Complete: true, Buckets: page}
	check(t, hub.SaveFleetTraffic("edge", report, time.Now()))
	for range 10 {
		hub.RecordTiming("site", false, model.RequestTiming{Total: time.Second, Status: 504})
	}
	check(t, hub.Close())
	hub = openStore(t, hubDir)
	check(t, hub.SaveFleetTraffic("edge", report, time.Now()))
	all, err := hub.Overview(start)
	check(t, err)
	s := all.Timing
	if all.KPI.TotalRequests != 104 || s == nil || s.Normal != 100 || s.AvgMS != 101.8 || s.WAFSamples != 90 || s.WAFMS != 0.1 || s.OriginSamples != 90 || s.OriginMS != 1 ||
		s.WebSocket != 1 || s.SSE != 1 || s.LongPoll != 1 || s.AvgLongMS != 25000 || s.ClientClosed != 3 || s.GatewayTimeout != 10 ||
		s.P50MS < 2 || s.P50MS > 2.13 || s.P95MS < 1000 || s.P95MS > 1063 || s.P99MS != s.P95MS {
		t.Fatalf("merged counts=%+v summary=%+v", all.KPI, s)
	}
	local, err := hub.OverviewForNode(start, "local")
	check(t, err)
	if local.Timing.Normal != 10 || local.Timing.WAFSamples != 0 || local.Timing.ClientClosed != 0 {
		t.Fatal(local.Timing)
	}
	remote, err := hub.OverviewForNode(start, "edge")
	check(t, err)
	if remote.Timing.Normal != 90 || remote.Timing.GatewayTimeout != 0 {
		t.Fatal(remote.Timing)
	}
	check(t, hub.DeleteFleetNode("edge"))
	var n int
	check(t, hub.db.QueryRow("SELECT count(*) FROM request_timing WHERE node_id='edge'").Scan(&n))
	if n != 0 {
		t.Fatal("orphaned remote timing")
	}
}

func TestInvalidOrStaleTimings(t *testing.T) {
	s := openStore(t, t.TempDir())
	now := time.Now()
	registerTrafficNode(t, s, "n", now)
	check(t, s.SaveSite(model.Site{ID: "s", NodeID: "n"}))
	_, err := s.UpdateFleetNodeHeartbeat("n", "", model.FleetHeartbeatRequest{AppliedRevision: 1}, now)
	check(t, err)
	one := model.TimingBucket{Normal: 1, NormalNS: 100, Histogram: map[uint16]int64{0: 1}}
	send := func(b model.TimingBucket, requests int64) error {
		return s.SaveFleetTraffic("n", model.FleetTrafficReport{Revision: 1, Complete: true, Buckets: []model.FleetTrafficBucket{{SiteID: "s", Minute: minuteOf(now), Requests: requests, LatencyNS: 100 * requests, Timing: &b}}}, now)
	}
	for _, mutate := range []func(*model.TimingBucket){
		func(x *model.TimingBucket) { x.Histogram = nil },
		func(x *model.TimingBucket) { x.Histogram = map[uint16]int64{65535: 1} },
		func(x *model.TimingBucket) { x.ClientClosed = -1 },
		func(x *model.TimingBucket) { x.LongPoll = 1 },
		func(x *model.TimingBucket) { x.OriginNS = 99 },
		func(x *model.TimingBucket) { x.WAFSamples = 2 },
		func(x *model.TimingBucket) { x.NormalNS = 101 },
	} {
		x := one
		mutate(&x)
		if !errors.Is(send(x, 1), ErrInvalidFleetTraffic) {
			t.Fatal("invalid timing accepted", x)
		}
	}
	check(t, send(one, 1))
	check(t, send(model.TimingBucket{SSE: 2, LongNS: 200}, 2))
	check(t, send(one, 1))
	view, err := s.Overview(now.Add(-time.Hour))
	check(t, err)
	if view.Timing == nil || view.Timing.SSE != 2 || view.Timing.Normal != 0 || view.Timing.P99MS != 0 {
		t.Fatal(view.Timing)
	}
}
