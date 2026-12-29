package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"
	"mogate/internal/model"
)

const (
	streamWakeInterval = 100 * time.Millisecond
	streamTimeout      = 3 * time.Second
)

type streamClient struct {
	dialer               websocket.Dialer
	url                  string
	header               http.Header
	enabled, wake, watch chan struct{}
	active               atomic.Pointer[agentStream]
}

type agentStream struct {
	conn       *websocket.Conn
	replies    chan *model.FleetHeartbeatResponse
	waiting    atomic.Bool
	watchUntil atomic.Int64
}

func (s *streamClient) init(client *http.Client, cfg model.FleetAgentConfig) {
	u, err := url.Parse(cfg.HubURL)
	if err != nil || u.Scheme != "https" {
		return // Even loopback HTTP tests must never send tokens on plain WS.
	}
	// Copy the validated TLS policy before net/http configures ALPN. A
	// WebSocket upgrade requires HTTP/1.1, including through a TLS proxy.
	tr := client.Transport.(*http.Transport)
	tlsConfig := tr.TLSClientConfig.Clone()
	tlsConfig.NextProtos = []string{"http/1.1"}
	s.dialer = websocket.Dialer{TLSClientConfig: tlsConfig, Proxy: tr.Proxy, HandshakeTimeout: 5 * time.Second}
	u.Scheme = "wss"
	s.url = u.JoinPath("api/v1/fleet/stream").String()
	s.header = make(http.Header)
	s.header.Set("X-MoGate-Node-ID", cfg.NodeID)
	s.header.Set("Authorization", "Bearer "+cfg.NodeToken)
	s.enabled, s.wake, s.watch = make(chan struct{}, 1), make(chan struct{}, 1), make(chan struct{}, 1)
}

func signalStream(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (s *streamClient) run(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-s.enabled: // An authenticated HTTPS heartbeat advertised support.
	}
	var warnings warningLimiter
	var backoff time.Duration
	for ctx.Err() == nil {
		lifetime := s.connect(ctx)
		if ctx.Err() != nil {
			return
		}
		// Never log remote close text, handshake bodies or bearer headers.
		warnings.warn(errors.New("stream unavailable, using HTTPS heartbeats"))
		if lifetime >= 45*time.Second {
			backoff = 0
		}
		backoff = min(time.Minute, max(time.Second, 2*backoff))
		delay := backoff - rand.N(backoff/5)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func (s *streamClient) connect(ctx context.Context) time.Duration {
	dialer := s.dialer
	// DialContext does not interrupt a blocked HTTP Upgrade read on cancel.
	// Close the underlying socket on shutdown, including during the handshake.
	var stop func() bool
	dialer.NetDialContext = func(dialCtx context.Context, network, addr string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(dialCtx, network, addr)
		if err == nil {
			stop = context.AfterFunc(ctx, func() { conn.Close() })
		}
		return conn, err
	}
	// Gorilla reports non-101 responses as failed handshakes. Never follow
	// a Location header, even if an upstream proxy redirects this endpoint.
	conn, _, err := dialer.DialContext(ctx, s.url, s.header)
	if stop != nil {
		defer stop()
	}
	if err != nil {
		return 0
	}
	defer conn.Close()
	started := time.Now()
	ws := &agentStream{conn: conn, replies: make(chan *model.FleetHeartbeatResponse, 1)}
	s.active.Store(ws)
	signalStream(s.wake)
	s.read(ws)
	s.active.CompareAndSwap(ws, nil)
	close(ws.replies)
	// An interrupted exchange falls back in sendHeartbeat itself.
	if !ws.waiting.Load() {
		signalStream(s.wake)
	}
	return time.Since(started)
}

func (s *streamClient) read(ws *agentStream) {
	ws.conn.SetReadLimit(64 << 20)
	for {
		if ws.conn.SetReadDeadline(time.Now().Add(45*time.Second)) != nil {
			return
		}
		kind, raw, err := ws.conn.ReadMessage()
		var frame model.FleetStreamFrame
		if err != nil || kind != websocket.TextMessage || !utf8.Valid(raw) || json.Unmarshal(raw, &frame) != nil ||
			len(frame.Heartbeat) != 0 || frame.Rooms != nil || frame.Revision != 0 ||
			(frame.Type != "watch" && frame.WatchSeconds != 0) || (frame.Type != "reply" && frame.Reply != nil) {
			return
		}
		switch frame.Type {
		case "reply":
			if frame.Reply == nil || !ws.waiting.CompareAndSwap(true, false) {
				return
			}
			ws.replies <- frame.Reply
		case "wake":
			signalStream(s.wake)
		case "watch":
			if frame.WatchSeconds < 1 || frame.WatchSeconds > 30 {
				return
			}
			now := time.Now()
			if ws.watchUntil.Swap(now.Add(time.Duration(frame.WatchSeconds)*time.Second).UnixNano()) <= now.UnixNano() {
				signalStream(s.watch)
			}
		default:
			return
		}
	}
}

// The heartbeat worker is the sole writer. Closing a timed-out connection
// makes it impossible to consume a delayed reply on the next exchange.
func (ws *agentStream) exchange(ctx context.Context, raw []byte) *model.FleetHeartbeatResponse {
	deadline := time.Now().Add(streamTimeout)
	ws.waiting.Store(true)
	if ws.conn.SetWriteDeadline(deadline) != nil || ws.conn.WriteJSON(model.FleetStreamFrame{Type: "heartbeat", Heartbeat: raw}) != nil {
		return nil
	}
	select {
	case resp := <-ws.replies:
		return resp
	case <-ctx.Done():
	case <-time.After(time.Until(deadline)):
	}
	return nil
}

func (a *Agent) sendHeartbeat(ctx context.Context, raw []byte) (model.FleetHeartbeatResponse, error) {
	if ws := a.stream.active.Load(); ws != nil && len(raw) <= 1<<20 {
		if resp := ws.exchange(ctx, raw); resp != nil {
			return *resp, nil
		}
		a.stream.active.CompareAndSwap(ws, nil)
		ws.conn.Close()
	}
	var resp model.FleetHeartbeatResponse
	if ctx.Err() != nil {
		return resp, ctx.Err()
	}
	err := send(ctx, a.client, a.opts.Config, "heartbeat", raw, &resp)
	if err == nil && resp.WSSCapable {
		signalStream(a.stream.enabled)
	}
	return resp, err
}

func (a *Agent) sendWatchedRooms(ws *agentStream) {
	if a.appliedRevision <= 0 || a.opts.RoomReport == nil || a.opts.ApplyRoomClears == nil {
		return
	}
	rooms := a.opts.RoomReport()
	if rooms == nil {
		return
	}
	raw, err := json.Marshal(model.FleetStreamFrame{Type: "rooms", Rooms: rooms, Revision: a.appliedRevision})
	if err != nil || len(raw) > 1<<20 {
		return
	}
	if ws.conn.SetWriteDeadline(time.Now().Add(time.Second)) != nil || ws.conn.WriteMessage(websocket.TextMessage, raw) != nil {
		ws.conn.Close()
	}
}
