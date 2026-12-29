package api

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"mogate/internal/model"
)

const roomStatsPath = "/sites/site-1/waiting-room/stats"

func listedRoom(t *testing.T, f *fixture, node string) map[string]any {
	t.Helper()
	items := f.call("GET", "/sites?traffic_node_id="+node, "", 200)["items"].([]any)
	return items[0].(map[string]any)["waiting_room_stats"].(map[string]any)
}

func TestRoomReportStates(t *testing.T) {
	f := setup(t)
	node, other := joinPeer(f, "east"), joinPeer(f, "west")
	edited := f.call("PUT", "/sites/site-1", fmt.Sprintf(`{"node_id":%q,"waiting_room":{"enabled":true,"max_concurrent":3}}`, node.NodeID), 200)
	if st := edited["waiting_room_stats"].(map[string]any); st["state"] != "pending" {
		t.Fatal("newly registered node must not report an empty room", st)
	}
	rev, err := f.s.Store.PolicyRevision()
	if err != nil {
		t.Fatal(err)
	}
	check := func(state string, active, queued float64) {
		t.Helper()
		for _, v := range []map[string]any{f.call("GET", roomStatsPath, "", 200), listedRoom(t, f, "")} {
			if v["state"] != state || v["active_users"] != active || v["queued_users"] != queued || v["max_concurrent"] != float64(3) {
				t.Fatalf("want %s active=%g queued=%g, got %v", state, active, queued, v)
			}
			if state == "ready" && v["sampled_at"] == nil {
				t.Fatal("remote sample has no measurement time")
			}
		}
	}

	hb := model.FleetHeartbeatRequest{AppliedRevision: rev}
	heartbeat(f, node, hb)
	check("unsupported", 0, 0)
	hb.Rooms = &model.FleetRoomReport{}
	heartbeat(f, node, hb)
	check("pending", 0, 0)
	sample := model.WaitingRoomStats{SiteID: "site-1", ActiveUsers: 3, QueuedUsers: 2, MaxConcurrent: 999, State: "offline"}
	hb.Rooms.Sites = []model.WaitingRoomStats{sample}
	heartbeat(f, other, hb)
	check("pending", 0, 0)
	heartbeat(f, node, hb)
	check("ready", 3, 2)
	if v := listedRoom(t, f, other.NodeID); v["queued_users"] != float64(2) || v["state"] != "ready" {
		t.Fatal("node filter must not redirect an exclusively assigned site", v)
	}

	for _, sites := range [][]model.WaitingRoomStats{
		nil, {sample, sample}, {{SiteID: "site-1", ActiveUsers: 4}}, {{SiteID: "site-1", QueuedUsers: -1}},
		{{SiteID: "site-1", QueuedUsers: 65537}}, {{SiteID: "site-1", AvgWaitSec: -1}},
		make([]model.WaitingRoomStats, roomReportLimit+1),
	} {
		hb.Rooms.Sites = sites
		heartbeat(f, node, hb)
		check("pending", 0, 0)
	}
	hb.Rooms.Sites = []model.WaitingRoomStats{{SiteID: "site-1"}}
	heartbeat(f, node, hb)
	check("ready", 0, 0)
	f.s.roomReports.forget(node.NodeID)
	check("pending", 0, 0)
	for _, tc := range []struct {
		age   time.Duration
		state string
	}{{30 * time.Second, "stale"}, {time.Minute, "offline"}} {
		at := time.Now().UTC().Add(-tc.age)
		if _, err := f.s.Store.UpdateFleetNodeHeartbeat(node.NodeID, "", hb, at); err != nil {
			t.Fatal(err)
		}
		f.s.recordRoomReport(node.NodeID, hb, at)
		check(tc.state, 0, 0)
	}
	heartbeat(f, node, hb)
	f.call("PUT", "/sites/site-1", `{"name":"new revision"}`, 200)
	check("stale", 0, 0)
	f.call("DELETE", "/fleet/nodes/"+node.NodeID, "", 200)
	check("missing", 0, 0)
}

func TestRoomReportBroadcast(t *testing.T) {
	f := setup(t)
	a, b := joinPeer(f, "east"), joinPeer(f, "west")
	f.call("PUT", "/sites/site-1", `{"node_id":"*","waiting_room":{"enabled":true,"max_concurrent":2}}`, 200)
	rev, err := f.s.Store.PolicyRevision()
	if err != nil {
		t.Fatal(err)
	}
	f.probe("/", 200)
	send := func(node fleetPeer, queued int, promoted uint64, mean float64) {
		t.Helper()
		heartbeat(f, node, model.FleetHeartbeatRequest{AppliedRevision: rev, Rooms: &model.FleetRoomReport{Sites: []model.WaitingRoomStats{
			{SiteID: "site-1", ActiveUsers: 2, QueuedUsers: queued, Promoted: promoted, AvgWaitSec: mean},
		}}})
	}
	send(a, 1, 3, 2)
	if v := listedRoom(t, f, ""); v["state"] != "partial" || v["reporting_nodes"] != float64(2) || v["total_nodes"] != float64(3) ||
		v["active_users"] != float64(3) || v["queued_users"] != float64(1) || v["max_concurrent"] != float64(4) {
		t.Fatal("partial", v)
	}
	if v := listedRoom(t, f, b.NodeID); v["state"] != "pending" {
		t.Fatal(v)
	}
	send(b, 4, 1, 10)
	for _, v := range []map[string]any{f.call("GET", roomStatsPath, "", 200), listedRoom(t, f, "")} {
		if v["state"] != "ready" || v["reporting_nodes"] != float64(3) || v["total_nodes"] != float64(3) ||
			v["active_users"] != float64(5) || v["queued_users"] != float64(5) || v["max_concurrent"] != float64(6) ||
			v["avg_wait_sec"] != float64(4) || v["promoted"] != float64(4) {
			t.Fatal("aggregate", v)
		}
	}
	for node, queued := range map[string]float64{"local": 0, a.NodeID: 1, b.NodeID: 4} {
		if v := listedRoom(t, f, node); v["state"] != "ready" || v["max_concurrent"] != float64(2) || v["queued_users"] != queued {
			t.Fatal(node, v)
		}
	}
}

func TestRoomReportPreJoinAndWireCompatibility(t *testing.T) {
	f := setup(t)
	f.call("PUT", "/sites/site-1", `{"waiting_room":{"enabled":true}}`, 200)
	f.probe("/", 200)
	f.s.SetFleetManaged(&model.FleetAgentConfig{NodeID: "edge"})
	if r := f.s.FleetRoomReport(); r == nil || len(r.Sites) != 0 {
		t.Fatal("leaked pre-join room", r)
	}
	// Empty response-only fields are in old snapshots' signed serialization.
	raw, err := json.Marshal(model.WaitingRoomStats{})
	if err != nil || string(raw) != `{"site_id":"","enabled":false,"max_concurrent":0,"active_users":0,"queued_users":0,"avg_wait_sec":0}` {
		t.Fatal("changed snapshot wire format", string(raw), err)
	}
}

func TestRoomReportDisabledAndBypass(t *testing.T) {
	f := setup(t)
	for _, tc := range []struct{ patch, state string }{
		{`{"waiting_room":{"enabled":false}}`, "disabled"},
		{`{"waiting_room":{"enabled":true},"mode":"bypass"}`, "bypass"},
		{`{"enabled":false,"mode":"protect"}`, "disabled"},
	} {
		f.call("PUT", "/sites/site-1", tc.patch, 200)
		if v := f.call("GET", roomStatsPath, "", 200); v["state"] != tc.state {
			t.Fatal(tc, v)
		}
	}
}

func TestRoomOnlineCoverage(t *testing.T) {
	f := setup(t)
	a, b := joinPeer(f, "east"), joinPeer(f, "west")
	f.call("PUT", "/sites/site-1", `{"node_id":"*","waiting_room":{"enabled":true,"max_concurrent":3}}`, 200)
	rev, err := f.s.Store.PolicyRevision()
	if err != nil {
		t.Fatal(err)
	}
	send := func(node fleetPeer, n *int) {
		heartbeat(f, node, model.FleetHeartbeatRequest{AppliedRevision: rev, Rooms: &model.FleetRoomReport{Sites: []model.WaitingRoomStats{
			{SiteID: "site-1", ActiveUsers: 2, OnlineUsers: n},
		}}})
	}
	check := func(node, state string, want any) {
		t.Helper()
		v := listedRoom(t, f, node)
		if v["state"] != state || v["online_users"] != want {
			t.Fatalf("node %q want %s online=%v got %v", node, state, want, v)
		}
	}
	send(a, new(1))
	send(b, nil)
	check(a.NodeID, "ready", float64(1))
	check(b.NodeID, "ready", nil)
	check("", "ready", nil)
	send(b, new(0))
	check(b.NodeID, "ready", float64(0))
	check("", "ready", float64(1))
	send(b, new(2))
	check("", "ready", float64(3))
	for _, bad := range []int{-1, 3} {
		send(a, &bad)
		check(a.NodeID, "pending", nil)
		check("", "partial", float64(2))
	}
	send(a, nil)
	check("", "ready", nil)
}
