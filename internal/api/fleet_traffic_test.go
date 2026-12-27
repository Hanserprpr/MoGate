package api

import (
	"fmt"
	"math"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestFleetTrafficViews(t *testing.T) {
	f := setup(t)
	a, b := joinPeer(f, "east"), joinPeer(f, "west")
	add := func(node string) string {
		return f.call("POST", "/sites", fmt.Sprintf(`{"node_id":%q,"name":"test","enabled":false,"listen_port":8088,"domains":["app.test"],"upstream":"http://127.0.0.1:9090"}`, node), 200)["id"].(string)
	}
	single, shared := add(a.NodeID), add("*")
	rev, err := f.s.Store.PolicyRevision()
	if err != nil {
		t.Fatal(err)
	}
	for i, peer := range []fleetPeer{a, b} {
		hb := heartbeat(f, peer, model.FleetHeartbeatRequest{QPS: float64(i + 3), AppliedRevision: rev})
		if !hb.TrafficEnabled {
			t.Fatal("hub did not advertise traffic")
		}
	}
	site := func(id, filter, state string, requests, blocked float64) {
		t.Helper()
		for _, row := range f.call("GET", "/sites?traffic_node_id="+filter, "", 200)["items"].([]any) {
			data := row.(map[string]any)
			if data["id"] == id {
				if data["traffic_state"] != state || data["requests_24h"] != requests || data["blocked_24h"] != blocked {
					t.Fatalf("site %s on %q: %v %v %v", id, filter, data["traffic_state"], data["requests_24h"], data["blocked_24h"])
				}
				return
			}
		}
		t.Fatal("missing", id)
	}
	overview := func(node, span, state string, requests, blocked, latency, qps float64) {
		t.Helper()
		data := f.call("GET", "/dashboard/overview?range="+span+"&node_id="+node, "", 200)
		k := data["kpi"].(map[string]any)
		rate := 100 * blocked / math.Max(1, requests)
		if data["traffic_state"] != state || k["total_requests"] != requests || k["blocked_requests"] != blocked || math.Abs(k["avg_latency_ms"].(float64)-latency) > 0.000001 || k["qps"] != qps || k["block_rate"] != rate {
			t.Fatalf("overview %q %s: %v %v", node, span, data["traffic_state"], k)
		}
		var sum, denied float64
		var previous string
		for _, row := range data["timeline"].([]any) {
			v := row.(map[string]any)
			ts := v["timestamp"].(string)
			if previous >= ts {
				t.Fatal("unsorted or duplicate minute")
			}
			previous = ts
			sum += v["requests"].(float64)
			denied += v["blocked"].(float64)
		}
		if sum != requests || denied != blocked {
			t.Fatal("timeline totals", data)
		}
	}
	site(single, "", "unavailable", 0, 0)
	overview(a.NodeID, "24h", "unavailable", 0, 0, 0, 0)
	overview("", "24h", "unavailable", 0, 0, 0, 0)
	// Do not mistake attacks in observe mode for blocked requests.
	fleetCall[any](f, a, "POST", "/fleet/events", model.FleetEventsRequest{Events: []model.AttackEvent{{Action: "observed", SiteID: single, ClientIP: "192.0.2.54"}}}, 200)
	now := time.Now().UTC().Truncate(time.Minute)
	bucket := func(id string, hours int, requests, blocked, ms int64) model.FleetTrafficBucket {
		return model.FleetTrafficBucket{SiteID: id, Minute: now.Add(-time.Duration(hours) * time.Hour).Unix(), Requests: requests, Blocked: blocked, LatencyNS: requests * ms * int64(time.Millisecond)}
	}
	const route = "/fleet/traffic"
	page := model.FleetTrafficReport{Revision: rev, Buckets: []model.FleetTrafficBucket{bucket(single, 0, 9, 2, 3), bucket(shared, 0, 1, 1, 1), bucket(single, 2, 3, 0, 1), bucket(single, 10, 10, 0, 2), bucket(single, 26, 10, 1, 1)}}
	fleetCall[any](f, fleetPeer{}, "POST", route, page, 401)
	fleetCall[any](f, b, "POST", route, page, 400)
	fleetCall[any](f, a, "POST", route, page, 200)
	site(single, "", "unavailable", 0, 0)
	page.Complete = true
	for range 2 {
		fleetCall[any](f, a, "POST", route, page, 200)
	}
	site(single, "", "ready", 22, 2)
	site(shared, "", "partial", 1, 1)
	overview(a.NodeID, "1h", "ready", 10, 3, 2.8, 3)
	overview(a.NodeID, "6h", "ready", 13, 3, 31.0/13, 3)
	overview("", "24h", "partial", 23, 3, 51.0/23, 3)
	overview(a.NodeID, "7d", "ready", 33, 4, 61.0/33, 3)
	// A completed empty report is a genuine zero, even with a nonzero current QPS.
	empty := model.FleetTrafficReport{Revision: rev, Complete: true}
	fleetCall[any](f, b, "POST", route, empty, 200)
	site(shared, b.NodeID, "ready", 0, 0)
	overview(b.NodeID, "1h", "ready", 0, 0, 0, 4)
	empty.Buckets = []model.FleetTrafficBucket{bucket(shared, 0, 8, 1, 2)}
	fleetCall[any](f, b, "POST", route, empty, 200)
	f.s.Store.Record(shared, true, 6*time.Millisecond)
	f.s.Store.Record(single, false, 2*time.Millisecond) // formerly local, never attribute to a
	overview("local", "1h", "ready", 2, 1, 4, 0)
	overview("", "1h", "ready", 20, 5, 2.6, 7)
	site(single, "", "ready", 22, 2)
	site(shared, "", "ready", 10, 3)
	site(shared, a.NodeID, "ready", 1, 1)
	site(shared, b.NodeID, "ready", 8, 1)
	site(shared, "local", "ready", 1, 1)
	// Recent counters must not keep an offline node visible.
	if _, err := f.s.Store.UpdateFleetNodeHeartbeat(a.NodeID, "", model.FleetHeartbeatRequest{}, now.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	site(single, "", "unavailable", 0, 0)
	overview("", "1h", "partial", 10, 2, 2.4, 4)
	overview(a.NodeID, "24h", "unavailable", 0, 0, 0, 0)
	if got, _ := f.s.Store.PolicyRevision(); got != rev {
		t.Fatal("telemetry bumped policy revision")
	}
}
