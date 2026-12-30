package api

import (
	"crypto/sha256"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mogate/internal/fleet"
	"mogate/internal/model"
)

// Exercise the actual TLS worker and two distinct proxies. A direct call to
// the agent's Stats alone would miss the original all-zero Hub regression.
func TestWaitingRoomFleetRoundTrip(t *testing.T) {
	hub, edge := setup(t), setup(t)
	server := httptest.NewTLSServer(hub.s)
	t.Cleanup(server.Close)
	n := joinPeer(hub, "edge")
	cfg := model.FleetAgentConfig{HubURL: server.URL, HubCertPin: fmt.Sprintf("%x", sha256.Sum256(server.Certificate().Raw)), NodeID: n.NodeID, NodeToken: n.NodeToken}
	hub.call("PUT", "/sites/site-1", fmt.Sprintf(`{"node_id":%q,"listen_port":%d,"bot_challenge":{"enabled":true,"always_on":false},"waiting_room":{"enabled":true,"require_challenge":false,"max_concurrent":1,"path_pattern":"/shop","custom_title":"等候中","exclude_routes":"GET /shop/feed"}}`, n.NodeID, edge.port), 200)
	edge.s.SetFleetManaged(&cfg)
	worker, err := fleet.NewAgent(fleet.AgentOptions{
		Config: cfg, HeartbeatInterval: 50 * time.Millisecond,
		ApplySnapshot: edge.s.ApplyFleetSnapshot, RoomReport: edge.s.FleetRoomReport, ApplyRoomClears: edge.s.ApplyRoomClears,
	})
	if err != nil {
		t.Fatal(err)
	}
	worker.Start(t.Context())
	t.Cleanup(worker.Close)
	const path = "/sites/site-1/waiting-room/"
	await := func(want float64) {
		t.Helper()
		until := time.Now().Add(5 * time.Second)
		for {
			s := hub.call("GET", path+"stats", "", 200)
			if s["state"] == "ready" && s["active_users"] == want && s["queued_users"] == want {
				return
			}
			if time.Now().After(until) {
				t.Fatalf("expected %v active and queued, got %v", want, s)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	await(0)
	if !strings.Contains(edge.probe("/shop", 200), `"path":"/shop"`) || !strings.Contains(edge.probe("/shop", 200), "等候中") {
		t.Fatal("expected one admitted visitor and one waiting visitor")
	}
	await(1)
	if !strings.Contains(edge.probe("/shop/feed", 200), `"path":"/shop/feed"`) {
		t.Fatal("excluded route queued at full capacity")
	}
	row := hub.call("GET", "/sites", "", 200)["items"].([]any)[0].(map[string]any)["waiting_room_stats"].(map[string]any)
	if row["queued_users"] != float64(1) || row["active_users"] != float64(1) {
		t.Fatal("site list did not use the remote counters", row)
	}
	hub.call("POST", path+"clear", "{}", 200)
	for _, f := range []*fixture{hub, edge} {
		s := f.call("GET", path+"stats", "", 200)
		if s["active_users"] != float64(0) || s["queued_users"] != float64(0) || s["state"] != "ready" {
			t.Fatal("clear returned before confirmation", s)
		}
	}
	if !strings.Contains(edge.probe("/shop", 200), `"path":"/shop"`) {
		t.Fatal("slot not released")
	}
}
