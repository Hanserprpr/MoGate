package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"mogate/internal/model"
)

type streamFixture struct {
	*fixture
	url    string
	dialer websocket.Dialer
}

func newStreamFixture(t *testing.T) *streamFixture {
	t.Helper()
	f := setup(t)
	h := httptest.NewTLSServer(f.s)
	t.Cleanup(h.Close)
	t.Cleanup(f.s.CloseFleetStreams)
	return &streamFixture{fixture: f, url: "wss" + strings.TrimPrefix(h.URL, "https") + "/api/v1/fleet/stream", dialer: websocket.Dialer{
		TLSClientConfig:  h.Client().Transport.(*http.Transport).TLSClientConfig,
		HandshakeTimeout: 3 * time.Second,
	}}
}

func (f *streamFixture) dial(peer fleetPeer, origin, query string, status int) *websocket.Conn {
	f.t.Helper()
	h := http.Header{}
	h.Set("Authorization", "Bearer "+peer.NodeToken)
	h.Set("X-MoGate-Node-ID", peer.NodeID)
	if origin != "" {
		h.Set("Origin", origin)
	}
	c, res, err := f.dialer.Dial(f.url+query, h)
	if res == nil {
		f.t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != status || (err == nil) != (status == 101) {
		f.t.Fatalf("stream handshake returned %d, want %d", res.StatusCode, status)
	}
	if c != nil {
		f.t.Cleanup(func() { c.Close() })
		c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	}
	return c
}

func readStream(t *testing.T, c *websocket.Conn, kind string) model.FleetStreamFrame {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	var frame model.FleetStreamFrame
	if err := c.ReadJSON(&frame); err != nil || frame.Type != kind {
		t.Fatalf("want %s, received %s: %v", kind, frame.Type, err)
	}
	return frame
}

func expectStreamClosed(t *testing.T, c *websocket.Conn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, _, err := c.ReadMessage()
	if err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("expected disconnect, got %v", err)
	}
}

func TestFleetStreamAuthenticationAndLimits(t *testing.T) {
	f := newStreamFixture(t)
	a, b := joinPeer(f.fixture, "a"), joinPeer(f.fixture, "b")
	f.dial(fleetPeer{}, "", "", 401)
	f.dial(fleetPeer{NodeID: a.NodeID, NodeToken: b.NodeToken}, "", "", 401)
	f.dial(fleetPeer{NodeID: a.NodeID, NodeToken: f.token}, "", "", 401)
	f.dial(a, "https://browser.invalid", "", 403)
	f.dial(a, "", "?token=invalid", 400)
	for _, raw := range [][]byte{
		[]byte(`{"type":"wake"}`),
		[]byte(`{"type":"heartbeat","heartbeat":{"active_sites":-1}}`),
		[]byte(`{"type":"heartbeat","heartbeat":null}`),
		[]byte(`{"type":"heartbeat","heartbeat":{}}{}`),
		bytes.Repeat([]byte("a"), streamReadLimit+1),
	} {
		c := f.dial(a, "", "", 101)
		// Oversized frames may make the peer close before WriteMessage returns.
		if err := c.WriteMessage(websocket.TextMessage, raw); err != nil && len(raw) <= streamReadLimit {
			t.Fatal(err)
		}
		expectStreamClosed(t, c)
	}
	c := f.dial(a, "", "", 101)
	if err := c.WriteMessage(websocket.BinaryMessage, []byte(`{"type":"heartbeat","heartbeat":{}}`)); err != nil {
		t.Fatal(err)
	}
	expectStreamClosed(t, c)
	c = f.dial(a, "", "", 101)
	for range 70 {
		if c.WriteJSON(model.FleetStreamFrame{Type: "rooms", Rooms: &model.FleetRoomReport{}, Revision: 1}) != nil {
			break
		}
	}
	expectStreamClosed(t, c)
	f.s.SetFleetManaged(&model.FleetAgentConfig{NodeID: "managed"})
	f.dial(a, "", "", 403)
}

func TestFleetStreamHeartbeatWatchAndPush(t *testing.T) {
	f := newStreamFixture(t)
	a := joinPeer(f.fixture, "edge")
	f.call("PUT", "/sites/site-1", fmt.Sprintf(`{"node_id":%q,"waiting_room":{"enabled":true,"max_concurrent":4}}`, a.NodeID), 200)
	rev, err := f.s.Store.PolicyRevision()
	if err != nil {
		t.Fatal(err)
	}
	c := f.dial(a, "", "", 101)
	sample := func(count int) *model.FleetRoomReport {
		return &model.FleetRoomReport{Sites: []model.WaitingRoomStats{{SiteID: "site-1", ActiveUsers: count}}}
	}
	beat := func() *model.FleetHeartbeatResponse {
		t.Helper()
		raw, _ := json.Marshal(model.FleetHeartbeatRequest{AppliedRevision: rev, QPS: 2, Rooms: sample(1)})
		if err := c.WriteJSON(model.FleetStreamFrame{Type: "heartbeat", Heartbeat: raw}); err != nil {
			t.Fatal(err)
		}
		reply := readStream(t, c, "reply").Reply
		if reply == nil || !reply.WSSCapable || reply.DesiredRevision != rev {
			t.Fatal("invalid reply")
		}
		return reply
	}
	if beat().SyncRequired {
		t.Fatal("unexpected policy sync")
	}
	n, err := f.s.Store.FleetNode(a.NodeID)
	if err != nil || n.QPS != 2 || n.LastSeenAt == nil {
		t.Fatal("heartbeat metrics not published", err)
	}
	row := f.call("GET", "/fleet/nodes", "", 200)["items"].([]any)[0].(map[string]any)
	if row["transport"] != "wss" {
		t.Fatal(row["transport"])
	}
	stats := func() float64 {
		t.Helper()
		return f.call("GET", "/waiting-room/stats", "", 200)["items"].([]any)[0].(map[string]any)["active_users"].(float64)
	}
	if stats() != 1 || readStream(t, c, "watch").WatchSeconds != 15 {
		t.Fatal("missing watch")
	}
	for i := 1; i <= 4; i++ {
		if err := c.WriteJSON(model.FleetStreamFrame{Type: "rooms", Revision: rev, Rooms: sample(i)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.WriteJSON(model.FleetStreamFrame{Type: "rooms", Revision: rev + 1, Rooms: sample(0)}); err != nil {
		t.Fatal(err)
	}
	for until := time.Now().Add(3 * time.Second); stats() != 4; {
		if time.Now().After(until) {
			t.Fatal("live rooms missing")
		}
		time.Sleep(5 * time.Millisecond)
	}
	after, err := f.s.Store.FleetNode(a.NodeID)
	if err != nil || !after.LastSeenAt.Equal(*n.LastSeenAt) {
		t.Fatal("rooms extended heartbeat liveness", err)
	}
	f.call("POST", "/fleet/nodes/"+a.NodeID+"/sync", "{}", 200)
	readStream(t, c, "wake") // Additional reads must not keep pushing watch frames.
	if !beat().SyncRequired {
		t.Fatal("forced sync not delivered")
	}
	f.call("PUT", "/sites/site-1", `{"name":"updated"}`, 200)
	readStream(t, c, "wake")
}

func TestFleetStreamReplacementAndShutdown(t *testing.T) {
	f := newStreamFixture(t)
	a, b := joinPeer(f.fixture, "a"), joinPeer(f.fixture, "b")
	open := func(n fleetPeer) *websocket.Conn {
		t.Helper()
		c := f.dial(n, "", "", 101)
		if err := c.WriteJSON(model.FleetStreamFrame{Type: "heartbeat", Heartbeat: json.RawMessage(`{}`)}); err != nil {
			t.Fatal(err)
		}
		readStream(t, c, "reply")
		return c
	}
	old, other := open(a), open(b)
	reg := &f.s.fleetStreams
	reg.mu.Lock()
	displaced := reg.nodes[a.NodeID]
	reg.mu.Unlock()
	current := open(a)
	expectStreamClosed(t, old)
	r := httptest.NewRequest("GET", "/", nil)
	r = r.WithContext(context.WithValue(r.Context(), fleetStreamKey{}, displaced))
	if f.s.validFleetStream(r, a.NodeID) || !reg.connected(a.NodeID) {
		t.Fatal("replacement identity not enforced")
	}
	reg.wake(a.NodeID)
	readStream(t, current, "wake")
	reg.watch(b.NodeID)
	readStream(t, other, "watch")
	reg.wake("")
	readStream(t, current, "wake")
	readStream(t, other, "wake")
	f.call("DELETE", "/fleet/nodes/"+a.NodeID, "", 200)
	expectStreamClosed(t, current)
	if reg.connected(a.NodeID) {
		t.Fatal("removed node still registered")
	}
	f.dial(a, "", "", 401)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 1000 {
				reg.wake("")
				reg.watch(b.NodeID)
				reg.connected(b.NodeID)
			}
		})
	}
	f.s.CloseFleetStreams()
	wg.Wait()
	if reg.connected(b.NodeID) {
		t.Fatal("shutdown retained stream")
	}
}
