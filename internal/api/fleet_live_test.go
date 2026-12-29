package api

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mogate/internal/fleet"
	"mogate/internal/model"
)

// Use the production heartbeat period. Every interactive operation must
// finish well before the next scheduled heartbeat, even behind a proxy.
func TestFleetLiveControl(t *testing.T) {
	hub, edge := setup(t), setup(t)
	var block atomic.Bool
	var httpBeats atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/fleet/stream" && block.Load() {
			http.Error(w, "upgrade not forwarded", http.StatusBadGateway)
			return
		}
		if r.URL.Path == "/api/v1/fleet/heartbeat" {
			httpBeats.Add(1)
		}
		hub.s.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	t.Cleanup(hub.s.CloseFleetStreams)
	n := joinPeer(hub, "edge")
	cfg := model.FleetAgentConfig{HubURL: server.URL, HubCertPin: fmt.Sprintf("%x", sha256.Sum256(server.Certificate().Raw)), NodeID: n.NodeID, NodeToken: n.NodeToken}
	const path = "/sites/site-1"
	hub.call("PUT", path, fmt.Sprintf(`{"node_id":%q,"listen_port":%d,"waiting_room":{"enabled":true,"max_concurrent":1,"custom_title":"InQueue"}}`, n.NodeID, edge.port), 200)
	edge.s.SetFleetManaged(&cfg)
	worker, err := fleet.NewAgent(fleet.AgentOptions{Config: cfg, Version: model.Version, ApplySnapshot: edge.s.ApplyFleetSnapshot,
		RoomReport: edge.s.FleetRoomReport, RoomChanges: edge.s.proxy.WaitingRoomChanges(), ApplyRoomClears: edge.s.ApplyRoomClears, RuntimeReport: edge.s.FleetRuntimeReport})
	if err != nil {
		t.Fatal(err)
	}
	worker.Start(t.Context())
	t.Cleanup(worker.Close)
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		until := time.Now().Add(5 * time.Second)
		for !ok() {
			if time.Now().After(until) {
				t.Fatalf("timeout waiting for %s (HTTPS beats=%d)", what, httpBeats.Load())
			}
			time.Sleep(30 * time.Millisecond)
		}
	}
	transport := func() any {
		return hub.call("GET", "/fleet/nodes", "", 200)["items"].([]any)[0].(map[string]any)["transport"]
	}
	synced := func() bool {
		v, err := hub.s.Store.FleetNode(n.NodeID)
		return err == nil && v.AppliedRevision > 0 && v.AppliedRevision == v.DesiredRevision && !v.SyncRequested
	}
	waitFor("WSS and initial policy", func() bool { return transport() == "wss" && synced() })
	if count := httpBeats.Load(); count != 1 {
		t.Fatal("expected exactly one HTTPS negotiation", count)
	}
	batch := func() map[string]any {
		t.Helper()
		rows := hub.call("GET", "/waiting-room/stats", "", 200)["items"].([]any)
		if len(rows) != 1 {
			t.Fatal("wrong room count", rows)
		}
		return rows[0].(map[string]any)
	}
	if r := batch(); r["site_id"] != "site-1" || r["state"] != "ready" {
		t.Fatal(r)
	}
	if !strings.Contains(edge.probe("/first", 200), `"path":"/first"`) || !strings.Contains(edge.probe("/second", 200), "InQueue") {
		t.Fatal("expected one queued visitor")
	}
	waitFor("live queue", func() bool { r := batch(); return r["queued_users"] == float64(1) && r["active_users"] == float64(1) })
	before := time.Now()
	hub.call("POST", path+"/waiting-room/clear", "{}", 200)
	if time.Since(before) > 5*time.Second || batch()["queued_users"] != float64(0) {
		t.Fatal("did not receive fast clear acknowledgement")
	}
	hub.call("PUT", path, `{"name":"new-policy"}`, 200)
	waitFor("policy notification", synced)
	if s, err := edge.s.Store.Site("site-1"); err != nil || s.Name != "new-policy" {
		t.Fatal("policy not applied", err)
	}
	for _, suffix := range []string{"/runtime", "/access-logs?limit=5"} {
		waitFor(suffix, func() bool {
			return hub.call("GET", path+suffix, "", 200)["remote"].(map[string]any)["state"] == "ready"
		})
	}
	if httpBeats.Load() != 1 {
		t.Fatal("HTTPS polling while WSS was healthy")
	}
	// Drop the open socket, block upgrades, and commit a policy. The next
	// HTTPS request must run promptly, even while dialing is unavailable.
	block.Store(true)
	hub.s.fleetStreams.forget(n.NodeID)
	waitFor("HTTPS fallback", func() bool { return transport() == "heartbeat" && httpBeats.Load() >= 2 })
	hub.call("PUT", path, `{"name":"during-outage"}`, 200)
	worker.NotifyBan()
	waitFor("HTTPS snapshot", func() bool { s, err := edge.s.Store.Site("site-1"); return err == nil && s.Name == "during-outage" })
	block.Store(false)
	waitFor("stream recovery", func() bool { return transport() == "wss" && synced() })
	hub.call("DELETE", "/fleet/nodes/"+n.NodeID, "", 200)
	if hub.s.fleetStreams.connected(n.NodeID) {
		t.Fatal("deleted node retained its socket")
	}
}

func TestLiveRoomProjection(t *testing.T) {
	f := setup(t)
	const batch = "/waiting-room/stats"
	count := func(want int) {
		t.Helper()
		if got := len(f.call("GET", batch, "", 200)["items"].([]any)); got != want {
			t.Fatal(got, want)
		}
	}
	count(0)
	f.call("PUT", "/sites/site-1", `{"waiting_room":{"enabled":true,"max_concurrent":1}}`, 200)
	f.probe("/", 200)
	count(1)
	row := f.call("GET", batch, "", 200)["items"].([]any)[0].(map[string]any)
	if row["active_users"] != float64(1) || row["state"] != "ready" || row["max_concurrent"] != float64(1) {
		t.Fatal(row)
	}
	f.call("PUT", "/sites/site-1", `{"mode":"bypass"}`, 200)
	count(0)
	f.call("PUT", "/sites/site-1", `{"mode":"protect","enabled":false}`, 200)
	count(0)
}
