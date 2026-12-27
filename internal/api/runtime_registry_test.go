package api

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"mogate/internal/model"
	"mogate/internal/proxy"
)

func TestRemoteRuntimeStates(t *testing.T) {
	f := setup(t)
	peer := joinPeer(f, "edge")
	config := fmt.Sprintf(`{"name":"remote","domains":["remote.test"],"node_id":%q,"enabled":false,"listen_port":18888,"upstream":"http://127.0.0.1:9001"}`, peer.NodeID)
	id := f.call("POST", "/sites", config, 200)["id"].(string)
	path := "/sites/" + id
	state := func(want string) map[string]any {
		t.Helper()
		data := f.call("GET", path+"/runtime", "", 200)
		meta := data["remote"].(map[string]any)
		if meta["state"] != want || meta["node_id"] != peer.NodeID || data["local"] != false {
			t.Fatal(want, data)
		}
		if want != "ready" && want != "stale" && data["cache"] != nil {
			t.Fatal("invented metrics", data)
		}
		return meta
	}
	heartbeat(f, peer, model.FleetHeartbeatRequest{Version: "1.5.1"})
	state("unsupported")
	hb := model.FleetHeartbeatRequest{RuntimeCapable: true, LastError: "apply fleet snapshot: listen tcp 127.0.0.1:18888: bind: address already in use"}
	heartbeat(f, peer, hb)
	if meta := state("pending"); meta["last_error"] != hb.LastError || meta["status"] != "error" {
		t.Fatal(meta)
	}
	queries := heartbeat(f, peer, hb).RuntimeQueries
	if len(queries) != 1 || queries[0].Logs {
		t.Fatal(queries)
	}
	report := runtimeReport{ID: queries[0].ID, SiteID: id, Revision: 1, Metrics: &runtimeMetrics{}}
	fleetCall[any](f, fleetPeer{}, "POST", "/fleet/runtime", report, 401)
	fleetCall[any](f, peer, "POST", "/fleet/runtime", runtimeReport{ID: report.ID, SiteID: id, Revision: 1, Logs: &proxy.AccessPage{}}, 400)
	fleetCall[any](f, peer, "POST", "/fleet/runtime", report, 200)
	state("stale")
	hb.LastError = ""
	hb.AppliedRevision, _ = f.s.Store.PolicyRevision()
	report.ID = heartbeat(f, peer, hb).RuntimeQueries[0].ID
	report.Revision = hb.AppliedRevision
	fleetCall[any](f, peer, "POST", "/fleet/runtime", report, 200)
	state("ready")
	if _, err := f.s.Store.UpdateFleetNodeHeartbeat(peer.NodeID, "", hb, time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	state("offline")
	heartbeat(f, peer, hb)
	f.call("DELETE", "/fleet/nodes/"+peer.NodeID, "", 200)
	state("missing")
	if len(f.s.runtimeReports.entries) > 0 {
		t.Fatal("removed node retained reports")
	}
}

func TestRemoteRuntimeQueryScope(t *testing.T) {
	f := setup(t)
	a, b := joinPeer(f, "a"), joinPeer(f, "b")
	body := fmt.Sprintf(`{"node_id":%q,"name":"moved","domains":["example.com"],"listen_port":8088,"enabled":false,"upstream":"http://127.0.0.1:8001"}`, a.NodeID)
	id := f.call("POST", "/sites", body, 200)["id"].(string)
	path := "/sites/" + id + "/access-logs"
	f.call("GET", path+"?limit=101", "", 400)
	for i := 0; i < 8; i++ {
		f.call("GET", fmt.Sprintf("%s?q=%d", path, i), "", 200)
	}
	f.call("GET", path+"?q=ninth", "", 429)
	hb := model.FleetHeartbeatRequest{RuntimeCapable: true}
	queries := heartbeat(f, a, hb).RuntimeQueries
	if len(queries) != 8 {
		t.Fatalf("got %d queries", len(queries))
	}
	f.call("PUT", "/sites/"+id, strings.Replace(body, a.NodeID, b.NodeID, 1), 200)
	report := runtimeReport{ID: queries[0].ID, SiteID: id, Revision: 1, Logs: &proxy.AccessPage{}}
	fleetCall[any](f, a, "POST", "/fleet/runtime", report, 400)
	fleetCall[any](f, b, "POST", "/fleet/runtime", report, 409)
	if len(heartbeat(f, b, hb).RuntimeQueries) != 0 {
		t.Fatal("forwarded old log query")
	}
	if data := f.call("GET", path+"?q=0", "", 200); data["items"] != nil {
		t.Fatal("leaked previous log page", data)
	}
}

func TestRemoteRuntimePreJoinData(t *testing.T) {
	f := setup(t)
	f.s.SetFleetManaged(&model.FleetAgentConfig{NodeID: "test"})
	q := model.FleetRuntimeQuery{ID: "id", SiteID: "site-1", Logs: true, Limit: 10}
	report, err := f.s.FleetRuntimeReport(t.Context(), q)
	if err != nil || report.(runtimeReport).Failure != "unavailable" {
		t.Fatal("pre-join data available", err)
	}
}

func TestRemoteRuntimeBroadcast(t *testing.T) {
	f := setup(t)
	a, b := joinPeer(f, "a"), joinPeer(f, "b")
	f.call("GET", "/sites/site-1/runtime?node_id="+a.NodeID, "", 400)
	body := `{"node_id":"*","name":"broadcast","domains":["example.com"],"listen_port":8088,"enabled":false,"upstream":"http://127.0.0.1:8001"}`
	id := f.call("POST", "/sites", body, 200)["id"].(string)
	path := "/sites/" + id
	if f.call("GET", path+"/runtime", "", 200)["local"] != true {
		t.Fatal("non-local default")
	}
	f.call("POST", path+"/cache/clear?node_id="+a.NodeID, "{}", 400)
	if f.call("GET", path+"/runtime?node_id="+a.NodeID, "", 200)["local"] != false {
		t.Fatal("not remote")
	}
	f.call("GET", path+"/access-logs?node_id="+b.NodeID, "", 200)
	hb := model.FleetHeartbeatRequest{RuntimeCapable: true}
	first, second := heartbeat(f, a, hb).RuntimeQueries, heartbeat(f, b, hb).RuntimeQueries
	if len(first) != 1 || first[0].Logs || len(second) != 1 || !second[0].Logs {
		t.Fatal(first, second)
	}
	report := runtimeReport{ID: first[0].ID, SiteID: id, Revision: 1, Metrics: &runtimeMetrics{}}
	fleetCall[any](f, b, "POST", "/fleet/runtime", report, 409)
	fleetCall[any](f, a, "POST", "/fleet/runtime", report, 200)
}
