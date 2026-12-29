package fleet

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"mogate/internal/model"
)

func streamAgent(t *testing.T, opts AgentOptions, upgrade http.HandlerFunc) (*Agent, <-chan []byte) {
	t.Helper()
	beats := make(chan []byte, 16)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /base/api/v1/fleet/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		checkAuth(t, r)
		b, _ := io.ReadAll(r.Body)
		beats <- b
		reply(w, model.FleetHeartbeatResponse{WSSCapable: true, DesiredRevision: 7})
	})
	mux.HandleFunc("GET /base/api/v1/fleet/stream", func(w http.ResponseWriter, r *http.Request) {
		checkAuth(t, r)
		if r.TLS == nil || r.ProtoMajor != 1 || r.URL.RawQuery != "" || len(r.Header.Values("Origin")) != 0 {
			t.Error("invalid machine upgrade request")
		}
		upgrade(w, r)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		t.Error("unexpected request or followed redirect", r.URL.Path)
		http.NotFound(w, r)
	})
	s := httptest.NewUnstartedServer(mux)
	s.EnableHTTP2 = true
	s.StartTLS()
	t.Cleanup(s.Close)
	opts.Config = model.FleetAgentConfig{HubURL: s.URL + "/base/", HubCertPin: fmt.Sprintf("%x", sha256.Sum256(s.Certificate().Raw)), NodeID: "agent", NodeToken: "secret"}
	a, err := NewAgent(opts)
	if err != nil {
		t.Fatal(err)
	}
	a.appliedRevision = 7
	t.Cleanup(a.Close)
	a.Start(t.Context())
	receive(t, beats) // Initial HTTPS negotiation.
	return a, beats
}

func streamServer(t *testing.T) (http.HandlerFunc, <-chan *websocket.Conn) {
	t.Helper()
	connected := make(chan *websocket.Conn, 4)
	return func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		connected <- conn
	}, connected
}

func streamFrame(t *testing.T, conn *websocket.Conn, want string) model.FleetStreamFrame {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var f model.FleetStreamFrame
	if err := conn.ReadJSON(&f); err != nil || f.Type != want {
		t.Fatalf("want %s got %s: %v", want, f.Type, err)
	}
	return f
}

func streamReply(t *testing.T, conn *websocket.Conn, commands ...model.FleetRoomClear) {
	t.Helper()
	if err := conn.WriteJSON(model.FleetStreamFrame{Type: "reply", Reply: &model.FleetHeartbeatResponse{DesiredRevision: 7, RoomClears: commands}}); err != nil {
		t.Fatal(err)
	}
}

func TestStreamWakeWatchAndClear(t *testing.T) {
	upgrade, connected := streamServer(t)
	changes := make(chan struct{}, 1)
	_, beats := streamAgent(t, AgentOptions{
		RoomChanges: changes,
		RoomReport: func() *model.FleetRoomReport {
			return &model.FleetRoomReport{Sites: []model.WaitingRoomStats{{SiteID: "site", ActiveUsers: 1}}}
		},
		ApplyRoomClears: func(commands []model.FleetRoomClear) []model.FleetRoomAck {
			return []model.FleetRoomAck{{ID: commands[0].ID, Success: true}}
		},
	}, upgrade)
	conn := receive(t, connected)
	defer conn.Close()
	streamFrame(t, conn, "heartbeat")
	streamReply(t, conn)
	for range 5 {
		if err := conn.WriteJSON(model.FleetStreamFrame{Type: "wake"}); err != nil {
			t.Fatal(err)
		}
	}
	streamFrame(t, conn, "heartbeat")
	streamReply(t, conn, model.FleetRoomClear{ID: "clear"})
	var ack model.FleetHeartbeatRequest
	if err := json.Unmarshal(streamFrame(t, conn, "heartbeat").Heartbeat, &ack); err != nil || len(ack.RoomAcks) != 1 || ack.RoomAcks[0].ID != "clear" || !ack.RoomAcks[0].Success {
		t.Fatal("missing immediate acknowledgement", err)
	}
	streamReply(t, conn)
	changes <- struct{}{}
	if err := conn.WriteJSON(model.FleetStreamFrame{Type: "watch", WatchSeconds: 2}); err != nil {
		t.Fatal(err)
	}
	measure := func() time.Time {
		t.Helper()
		f := streamFrame(t, conn, "rooms")
		if f.Revision != 7 || f.Rooms == nil || len(f.Rooms.Sites) != 1 || f.Rooms.Sites[0].ActiveUsers != 1 {
			t.Fatal("bad room sample")
		}
		return time.Now()
	}
	first := measure()
	for range 1000 {
		signalStream(changes)
	}
	if elapsed := measure().Sub(first); elapsed < 160*time.Millisecond || elapsed > 900*time.Millisecond {
		t.Fatal("change delivery not coalesced", elapsed)
	}
	measure() // Periodic sample with no new mutations.
	time.Sleep(time.Until(first.Add(2150 * time.Millisecond)))
	signalStream(changes)
	if err := conn.WriteJSON(model.FleetStreamFrame{Type: "wake"}); err != nil {
		t.Fatal(err)
	}
	streamFrame(t, conn, "heartbeat") // No samples after lease expiry.
	streamReply(t, conn)
	if len(beats) != 0 {
		t.Fatal("unexpected HTTPS fallback")
	}
}

func TestStreamFallbackAndReconnect(t *testing.T) {
	upgrade, connected := streamServer(t)
	_, beats := streamAgent(t, AgentOptions{}, upgrade)
	conn := receive(t, connected)
	first := streamFrame(t, conn, "heartbeat")
	conn.Close()
	if !bytes.Equal(receive(t, beats), first.Heartbeat) {
		t.Fatal("lost heartbeat not retried intact")
	}
	conn = receive(t, connected)
	streamFrame(t, conn, "heartbeat")
	streamReply(t, conn)
	conn.Close()
	receive(t, beats) // Dropped idle stream triggers HTTPS before the next interval.
}

func TestStreamTimeout(t *testing.T) {
	upgrade, connected := streamServer(t)
	_, beats := streamAgent(t, AgentOptions{}, upgrade)
	conn := receive(t, connected)
	defer conn.Close()
	first := streamFrame(t, conn, "heartbeat")
	select {
	case b := <-beats:
		if !bytes.Equal(b, first.Heartbeat) {
			t.Fatal("changed payload on fallback")
		}
	case <-time.After(streamTimeout + 2*time.Second):
		t.Fatal("stalled WSS blocked HTTPS")
	}
}

func TestStreamRejectRedirectAndStopBlockedHandshake(t *testing.T) {
	first := make(chan struct{}, 1)
	stalled := make(chan struct{}, 1)
	a, _ := streamAgent(t, AgentOptions{}, func(w http.ResponseWriter, r *http.Request) {
		select {
		case first <- struct{}{}:
			http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
		default:
			stalled <- struct{}{}
			<-r.Context().Done()
		}
	})
	receive(t, stalled)
	started := time.Now()
	a.Close()
	if time.Since(started) > time.Second {
		t.Fatal("shutdown waited for upgrade timeout")
	}
}

func TestStreamNeverUsesPlainWS(t *testing.T) {
	a := testAgent(t, "http://127.0.0.1", AgentOptions{})
	if a.stream.enabled != nil {
		t.Fatal("WebSocket credentials require TLS")
	}
}

func TestStreamTrafficSchedule(t *testing.T) {
	a := &Agent{traffic: make(chan struct{}, 1), opts: AgentOptions{HeartbeatInterval: 10 * time.Second}}
	start := time.Now()
	for _, tc := range []struct {
		after, rev int64
		want       bool
	}{
		{0, 7, true}, {1, 7, false}, {9, 7, false}, {10, 7, true}, {11, 8, true}, {20, 8, false}, {21, 8, true},
	} {
		a.appliedRevision = tc.rev
		a.scheduleTraffic(start.Add(time.Duration(tc.after) * time.Second))
		scheduled := false
		select {
		case <-a.traffic:
			scheduled = true
		default:
		}
		if scheduled != tc.want || a.trafficRevision.Load() != tc.rev {
			t.Fatal("incorrect traffic schedule", tc)
		}
	}
}
