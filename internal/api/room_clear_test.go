package api

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mogate/internal/model"
)

const roomClearPath = "/sites/site-1/waiting-room/clear"

// Issue a real authenticated console request while the test drives heartbeats.
func beginRoomClear(t *testing.T, f *fixture) (context.CancelFunc, func(int)) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	req := httptest.NewRequestWithContext(ctx, "POST", "/api/v1"+roomClearPath, strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+f.token)
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.s.ServeHTTP(w, req)
	}()
	await := func(want int) {
		t.Helper()
		select {
		case <-done:
			if w.Code != want {
				t.Fatalf("clear returned %d, want %d: %s", w.Code, want, w.Body)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("room clear request did not finish")
		}
	}
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		f.s.roomClears.mu.Lock()
		pending := f.s.roomClears.pending["site-1"] != nil
		f.s.roomClears.mu.Unlock()
		if pending {
			return cancel, await
		}
		select {
		case <-done:
			t.Fatalf("unexpected synchronous response %d: %s", w.Code, w.Body)
		case <-time.After(time.Millisecond):
		}
	}
	t.Fatal("room clear was never queued")
	return nil, nil
}

func TestFleetRoomClear(t *testing.T) {
	hub, agent := setup(t), setup(t)
	node, other := joinPeer(hub, "edge"), joinPeer(hub, "other")
	hub.call("PUT", "/sites/site-1", fmt.Sprintf(`{"node_id":%q,"listen_port":%d,"waiting_room":{"enabled":true,"max_concurrent":1,"path_pattern":"/shop","custom_title":"等候中"}}`, node.NodeID, agent.port), 200)
	snap := fleetCall[model.FleetSnapshot](hub, node, "GET", "/fleet/snapshot", nil, 200)
	agent.s.SetFleetManaged(&model.FleetAgentConfig{NodeID: node.NodeID})
	if err := agent.s.ApplyFleetSnapshot(snap); err != nil {
		t.Fatal(err)
	}
	agent.probe("/shop", 200)
	if !strings.Contains(agent.probe("/shop", 200), "等候中") {
		t.Fatal("second visitor not queued")
	}
	sample := func() model.FleetHeartbeatRequest {
		return model.FleetHeartbeatRequest{AppliedRevision: snap.Revision, Rooms: agent.s.FleetRoomReport()}
	}
	// A legacy node cannot receive a clear command.
	heartbeat(hub, node, model.FleetHeartbeatRequest{AppliedRevision: snap.Revision})
	hub.call("POST", roomClearPath, "{}", 409)
	heartbeat(hub, node, sample())
	_, await := beginRoomClear(t, hub)
	hub.call("POST", roomClearPath, "{}", 409)
	if commands := heartbeat(hub, other, model.FleetHeartbeatRequest{AppliedRevision: snap.Revision, Rooms: &model.FleetRoomReport{}}).RoomClears; len(commands) != 0 {
		t.Fatal("foreign command", commands)
	}
	cmds := heartbeat(hub, node, sample()).RoomClears
	if len(cmds) != 1 || cmds[0].NodeID != node.NodeID {
		t.Fatal(cmds)
	}
	if len(heartbeat(hub, node, sample()).RoomClears) != 0 {
		t.Fatal("command sent twice")
	}
	for _, mutate := range []func(*model.FleetRoomClear){
		func(c *model.FleetRoomClear) { c.NodeID = other.NodeID },
		func(c *model.FleetRoomClear) { c.ExpiresAt = time.Now().Add(-time.Minute) },
		func(c *model.FleetRoomClear) { c.SiteID = "missing" },
		func(c *model.FleetRoomClear) { c.Revision++ },
		func(c *model.FleetRoomClear) { c.SiteStamp++ },
	} {
		c := cmds[0]
		mutate(&c)
		if acks := agent.s.ApplyRoomClears([]model.FleetRoomClear{c}); len(acks) > 0 && acks[0].Success {
			t.Fatal("invalid command accepted", c)
		}
	}
	if st := sample().Rooms.Sites[0]; st.ActiveUsers != 1 || st.QueuedUsers != 1 {
		t.Fatal("invalid command cleared", st)
	}
	acks := agent.s.ApplyRoomClears(cmds)
	if len(acks) != 1 || !acks[0].Success {
		t.Fatal(acks)
	}
	hb := sample()
	if st := hb.Rooms.Sites[0]; st.ActiveUsers != 0 || st.QueuedUsers != 0 {
		t.Fatal(st)
	}
	heartbeat(hub, other, model.FleetHeartbeatRequest{AppliedRevision: snap.Revision, Rooms: &model.FleetRoomReport{}, RoomAcks: acks})
	bad := acks[0]
	bad.ID = "unrelated"
	hb.RoomAcks = []model.FleetRoomAck{bad}
	heartbeat(hub, node, hb)
	hub.call("POST", roomClearPath, "{}", 409)
	hb.RoomAcks = acks
	heartbeat(hub, node, hb)
	await(200)
	if stats := hub.call("GET", "/sites/site-1/waiting-room/stats", "", 200); stats["active_users"] != float64(0) || stats["queued_users"] != float64(0) {
		t.Fatal(stats)
	}
	agent.probe("/shop", 200)
	if a := agent.s.ApplyRoomClears(cmds); len(a) != 1 || !a[0].Success || sample().Rooms.Sites[0].ActiveUsers != 1 {
		t.Fatal("duplicate command revoked a new pass", a)
	}
}

func TestBroadcastRoomClear(t *testing.T) {
	f := setup(t)
	a, b := joinPeer(f, "a"), joinPeer(f, "b")
	f.call("PUT", "/sites/site-1", `{"node_id":"*","waiting_room":{"enabled":true,"max_concurrent":1}}`, 200)
	f.probe("/shop", 200)
	site, err := f.s.Store.Site("site-1")
	if err != nil {
		t.Fatal(err)
	}
	rev, err := f.s.Store.PolicyRevision()
	if err != nil {
		t.Fatal(err)
	}
	hb := model.FleetHeartbeatRequest{AppliedRevision: rev, Rooms: &model.FleetRoomReport{Sites: []model.WaitingRoomStats{{SiteID: site.ID, ActiveUsers: 1, MaxConcurrent: 1, Enabled: true}}}}
	heartbeat(f, a, hb)
	f.call("POST", roomClearPath, "{}", 409)
	heartbeat(f, b, hb)
	f.call("POST", roomClearPath+"?node_id="+a.NodeID, "{}", 400)
	cancel, await := beginRoomClear(t, f)
	cancel()
	await(504)
	if len(heartbeat(f, a, hb).RoomClears) != 0 {
		t.Fatal("cancelled command sent")
	}
	_, await = beginRoomClear(t, f)
	if got := f.s.roomClearHeartbeat(a.NodeID, hb, time.Now().Add(time.Minute)); len(got) != 0 {
		t.Fatal("expired command sent")
	}
	await(504)
	ack := func(peer fleetPeer, success bool) {
		t.Helper()
		cmds := heartbeat(f, peer, hb).RoomClears
		if len(cmds) != 1 {
			t.Fatal(cmds)
		}
		msg := hb
		msg.RoomAcks = []model.FleetRoomAck{{ID: cmds[0].ID, SiteID: site.ID, Revision: rev, Success: success}}
		heartbeat(f, peer, msg)
	}
	for _, success := range []bool{false, true} {
		_, await = beginRoomClear(t, f)
		ack(a, true)
		if n := f.s.proxy.WaitingRoomStats(site).ActiveUsers; n != 1 {
			t.Fatal("local room cleared prematurely")
		}
		ack(b, success)
		if success {
			await(200)
			if n := f.s.proxy.WaitingRoomStats(site).ActiveUsers; n != 0 {
				t.Fatal("local room not cleared")
			}
		} else {
			await(409)
		}
	}
	_, await = beginRoomClear(t, f)
	c := joinPeer(f, "new")
	if len(heartbeat(f, a, hb).RoomClears) != 0 {
		t.Fatal("command sent after node registration")
	}
	await(409)
	heartbeat(f, c, hb)
	_, await = beginRoomClear(t, f)
	ack(c, true)
	f.call("DELETE", "/fleet/nodes/"+c.NodeID, "", 200)
	await(409)
	_, await = beginRoomClear(t, f)
	f.call("POST", "/fleet/nodes/"+a.NodeID+"/sync", "{}", 200)
	if len(heartbeat(f, a, hb).RoomClears) != 0 {
		t.Fatal("command sent during forced synchronization")
	}
	await(409)
	heartbeat(f, a, hb)
	_, await = beginRoomClear(t, f)
	f.call("PUT", "/sites/site-1", `{"node_id":"local"}`, 200)
	if len(heartbeat(f, a, hb).RoomClears) != 0 {
		t.Fatal("command sent after reassignment")
	}
	await(409)
}
