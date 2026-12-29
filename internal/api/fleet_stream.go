package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"

	"mogate/internal/model"
)

const (
	streamWriteTimeout = 5 * time.Second
	streamHeartbeatTTL = 45 * time.Second
	streamWatchSeconds = 15
	streamReadLimit    = (1 << 20) + 256 // 1 MiB heartbeat plus its envelope.
)

// The registry only publishes hints. A slow or disconnected node must not
// stall a policy commit, an administrator's read, or other nodes' heartbeats.
type fleetStreamRegistry struct {
	mu     sync.Mutex
	nodes  map[string]*fleetStream
	closed bool
	wg     sync.WaitGroup
}

type fleetStream struct {
	conn              *websocket.Conn
	wake, watch, stop chan struct{}
	reply             chan *model.FleetHeartbeatResponse
	lastWatch         time.Time // protected by fleetStreamRegistry.mu
}

type fleetStreamKey struct{}

func (reg *fleetStreamRegistry) connected(id string) bool {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	return reg.nodes[id] != nil
}

func (reg *fleetStreamRegistry) wake(id string) {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	notify := func(stream *fleetStream) {
		select {
		case stream.wake <- struct{}{}:
		default: // A pending heartbeat already covers this change.
		}
	}
	if id == "" {
		for _, stream := range reg.nodes {
			notify(stream)
		}
	} else if stream := reg.nodes[id]; stream != nil {
		notify(stream)
	}
}

func (reg *fleetStreamRegistry) watch(id string) {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	stream := reg.nodes[id]
	if stream == nil || time.Since(stream.lastWatch) < 5*time.Second {
		return
	}
	select {
	case stream.watch <- struct{}{}:
		stream.lastWatch = time.Now()
	default:
	}
}

func (reg *fleetStreamRegistry) attach(id string, stream *fleetStream) bool {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if reg.closed {
		return false
	}
	if reg.nodes == nil {
		reg.nodes = make(map[string]*fleetStream)
	}
	if old := reg.nodes[id]; old != nil {
		close(old.stop)
	}
	reg.wg.Add(1)
	reg.nodes[id] = stream
	return true
}

func (reg *fleetStreamRegistry) forget(id string) {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if stream := reg.nodes[id]; stream != nil {
		delete(reg.nodes, id)
		close(stream.stop)
	}
}

// HTTP shutdown does not track hijacked connections. Stop the writers, whose
// connection closes unblock their readers, and wait for both halves to exit.
func (s *Server) CloseFleetStreams() {
	reg := &s.fleetStreams
	reg.mu.Lock()
	reg.closed = true
	for _, stream := range reg.nodes {
		close(stream.stop)
	}
	reg.nodes = nil
	reg.mu.Unlock()
	reg.wg.Wait()
}

// Called with fleetBans.mu held, the same lock used for replacing a stream.
// A displaced connection must not publish a late heartbeat or receive work.
// Ordinary HTTPS heartbeats have no stream identity and remain supported.
func (s *Server) validFleetStream(r *http.Request, id string) bool {
	stream, ok := r.Context().Value(fleetStreamKey{}).(*fleetStream)
	if !ok {
		return true
	}
	reg := &s.fleetStreams
	reg.mu.Lock()
	defer reg.mu.Unlock()
	return reg.nodes[id] == stream
}

// serveFleetNode has already authenticated the node bearer and enforced the
// admin network ACL. This is a machine-only endpoint, never a browser session.
func (s *Server) serveFleetStream(w http.ResponseWriter, r *http.Request, node model.FleetNode) {
	if r.URL.RawQuery != "" || len(r.Header.Values("Authorization")) != 1 || len(r.Header.Values("X-MoGate-Node-ID")) != 1 {
		respond(w, nil, bad("invalid fleet stream request"))
		return
	}
	upgrader := websocket.Upgrader{
		HandshakeTimeout: streamWriteTimeout,
		CheckOrigin:      func(r *http.Request) bool { return len(r.Header.Values("Origin")) == 0 },
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	stream := &fleetStream{
		conn: conn, wake: make(chan struct{}, 1), watch: make(chan struct{}, 1),
		stop: make(chan struct{}), reply: make(chan *model.FleetHeartbeatResponse),
	}
	reg := &s.fleetStreams
	// Deletion can race the network handshake. Recheck the node in the
	// existing publication critical section, never under the registry lock.
	s.fleetBans.mu.Lock()
	_, err = s.Store.FleetNode(node.ID)
	attached := err == nil && s.fleetManaged.Load() == nil && reg.attach(node.ID, stream)
	s.fleetBans.mu.Unlock()
	if !attached {
		conn.Close()
		return
	}
	defer reg.wg.Done()
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		defer conn.Close()
		stream.writeLoop(s.Store.Closing())
	}()
	defer func() {
		reg.mu.Lock()
		if reg.nodes[node.ID] == stream {
			delete(reg.nodes, node.ID)
			close(stream.stop)
		}
		reg.mu.Unlock()
		<-exited
	}()
	r = r.WithContext(context.WithValue(r.Context(), fleetStreamKey{}, stream))
	stream.readLoop(s, r, node, exited)
}

func (stream *fleetStream) writeLoop(closing <-chan struct{}) {
	for {
		var frame model.FleetStreamFrame
		select {
		case <-stream.stop:
			return
		case <-closing:
			return
		case <-stream.wake:
			frame.Type = "wake"
		case <-stream.watch:
			frame.Type, frame.WatchSeconds = "watch", streamWatchSeconds
		case reply := <-stream.reply:
			frame.Type, frame.Reply = "reply", reply
		}
		raw, err := json.Marshal(frame)
		if err != nil || len(raw) > 64<<20 {
			return
		}
		select {
		case <-stream.stop:
			return
		default:
		}
		if stream.conn.SetWriteDeadline(time.Now().Add(streamWriteTimeout)) != nil || stream.conn.WriteMessage(websocket.TextMessage, raw) != nil {
			return
		}
	}
}

func (stream *fleetStream) readLoop(s *Server, r *http.Request, node model.FleetNode, exited <-chan struct{}) {
	conn := stream.conn
	conn.SetReadLimit(streamReadLimit)
	// Allow short bursts of heartbeats and watched changes. Count control
	// frames too, before they can generate unbounded ping replies.
	window := time.Now()
	var messages, size int
	allow := func(n int) bool {
		if time.Since(window) >= time.Second {
			window, messages, size = time.Now(), 0, 0
		}
		messages++
		size += n
		return messages <= 32 && size <= 12<<20
	}
	bounded := func(handle func(string) error) func(string) error {
		return func(text string) error {
			if !allow(len(text)) {
				return websocket.ErrReadLimit
			}
			return handle(text)
		}
	}
	conn.SetPingHandler(bounded(conn.PingHandler()))
	conn.SetPongHandler(bounded(conn.PongHandler()))
	if conn.SetReadDeadline(time.Now().Add(streamHeartbeatTTL)) != nil {
		return
	}
	for {
		kind, raw, err := conn.ReadMessage()
		if err != nil || kind != websocket.TextMessage || !allow(len(raw)) || !utf8.Valid(raw) {
			return
		}
		if s.fleetManaged.Load() != nil {
			return
		}
		if acl := s.access.Load(); acl != nil && len(acl.allow) > 0 && !acl.permits(acl.resolver.Resolve(r)) {
			return
		}
		var frame model.FleetStreamFrame
		if json.Unmarshal(raw, &frame) != nil || frame.Reply != nil || frame.WatchSeconds != 0 {
			return
		}
		switch frame.Type {
		case "heartbeat":
			if frame.Rooms != nil || frame.Revision != 0 || len(frame.Heartbeat) == 0 || len(frame.Heartbeat) > 1<<20 {
				return
			}
			req := r.WithContext(r.Context())
			req.Body = io.NopCloser(bytes.NewReader(frame.Heartbeat))
			result, err := s.fleetHeartbeat(req, node)
			reply, ok := result.(model.FleetHeartbeatResponse)
			if err != nil || !ok {
				return
			}
			// Room samples and control frames cannot keep an idle node online.
			if conn.SetReadDeadline(time.Now().Add(streamHeartbeatTTL)) != nil {
				return
			}
			select {
			case stream.reply <- &reply:
			case <-stream.stop:
				return
			case <-exited:
				return
			}
		case "rooms":
			if len(frame.Heartbeat) != 0 || frame.Rooms == nil || frame.Revision <= 0 {
				return
			}
			s.fleetStreams.mu.Lock()
			watching := time.Since(stream.lastWatch) < (streamWatchSeconds+5)*time.Second
			s.fleetStreams.mu.Unlock()
			if watching {
				s.receiveLiveRooms(r, node.ID, frame)
			}
		default:
			return
		}
	}
}
