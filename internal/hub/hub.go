// Package hub fans out live events without waiting for slow control plane clients.
package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"runtime"
	"sync"
	"time"

	"mogate/internal/model"
)

const interval = 2 * time.Second

type bucket struct {
	slot              int64
	requests, blocked int64
	latency           time.Duration
}

type Labels struct {
	Engine, AttackType string
}

type clientMeta struct {
	username, sessionID string
	disconnected        chan struct{}
}

type Hub struct {
	// Optional counters share the existing Record and broadcast locks.
	requests *uint64           // stats
	blocked  map[Labels]uint64 // mu
	started  time.Time
	mu       sync.Mutex
	clients  map[chan []byte]clientMeta
	done     chan struct{}
	stopped  chan struct{}
	once     sync.Once

	stats      sync.Mutex
	ring       [8]bucket
	period     bucket
	cpu        float64
	lastCPU    float64
	lastSample time.Time
}

func New() *Hub {
	now := time.Now()
	h := &Hub{started: now, lastSample: now, lastCPU: cpuTime(), clients: make(map[chan []byte]clientMeta), done: make(chan struct{}), stopped: make(chan struct{})}
	go h.run()
	return h
}

func (h *Hub) EnableMetrics(enabled bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stats.Lock()
	defer h.stats.Unlock()
	if !enabled {
		h.requests, h.blocked = nil, nil
	} else if h.requests == nil {
		h.requests, h.blocked = new(uint64), make(map[Labels]uint64)
	}
}

func (h *Hub) Counters() (uint64, map[Labels]uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stats.Lock()
	defer h.stats.Unlock()
	if h.requests == nil {
		return 0, nil
	}
	return *h.requests, maps.Clone(h.blocked)
}

func (h *Hub) Close() {
	h.once.Do(func() { close(h.done) })
	<-h.stopped
}

func (h *Hub) run() {
	defer close(h.stopped)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-h.done:
			return
		case now := <-t.C:
			c := cpuTime()
			h.stats.Lock()
			h.cpu = max(0, (c-h.lastCPU)*100/now.Sub(h.lastSample).Seconds())
			elapsed := now.Sub(h.lastSample).Seconds()
			period := h.period
			h.period = bucket{}
			h.lastSample, h.lastCPU = now, c
			h.stats.Unlock()
			tick, _ := h.Current()
			// Use complete, non-overlapping intervals for the SSE feed.
			// A rolling sample taken on a boundary can miss the first bucket.
			tick.QPS = float64(period.requests) / elapsed
			tick.BlockedPS = float64(period.blocked) / elapsed
			h.broadcast("metrics_tick", tick)
		}
	}
}

func (h *Hub) Record(blocked bool, latency time.Duration) {
	h.stats.Lock()
	defer h.stats.Unlock()
	slot := int64(time.Since(h.started) / (interval / time.Duration(len(h.ring))))
	b := &h.ring[slot%int64(len(h.ring))]
	if b.slot != slot {
		*b = bucket{slot: slot}
	}
	if h.requests != nil {
		*h.requests++
	}
	b.requests++
	h.period.requests++
	if blocked {
		b.blocked++
		h.period.blocked++
	}
	b.latency += latency
}

// Current returns rates over the recent two seconds and mean request latency in ms.
func (h *Hub) Current() (model.MetricsTick, float64) {
	h.stats.Lock()
	now := time.Now()
	slot := int64(now.Sub(h.started) / (interval / time.Duration(len(h.ring))))
	var all bucket
	for _, b := range h.ring {
		if slot-b.slot < int64(len(h.ring)) {
			all.requests += b.requests
			all.blocked += b.blocked
			all.latency += b.latency
		}
	}
	cpu := h.cpu
	h.stats.Unlock()
	var avg float64
	if all.requests > 0 {
		avg = float64(all.latency) / float64(time.Millisecond) / float64(all.requests)
	}
	return model.MetricsTick{QPS: float64(all.requests) / interval.Seconds(), BlockedPS: float64(all.blocked) / interval.Seconds(), CPUPercent: cpu, MemoryRSSMB: rssMB(), Timestamp: now.UTC()}, avg
}

func (h *Hub) Health(sqliteMB float64) model.Health {
	tick, _ := h.Current()
	total, used := hostMemory()
	return model.Health{CPUPercent: tick.CPUPercent, MemTotalMB: total, MemUsedMB: used, ProcessRSSMB: tick.MemoryRSSMB, Goroutines: runtime.NumGoroutine(), UptimeSeconds: int64(time.Since(h.started).Seconds()), SQLiteSizeMB: sqliteMB, Version: model.Version}
}

func (h *Hub) Publish(e model.AttackEvent) { h.broadcast("attack_event", e.Summary()) }

func (h *Hub) broadcast(kind string, value any) {
	h.mu.Lock()
	if h.blocked != nil {
		if e, ok := value.(model.AttackSummary); ok && e.Action == "blocked" {
			// RepeatCount is cumulative for coalesced events. Count each
			// published occurrence exactly once, limiting external cardinality.
			key := Labels{e.Engine, e.AttackType}
			if _, known := h.blocked[key]; !known && (len(h.blocked) >= 1024 || len(e.Engine)+len(e.AttackType) > 256) {
				key = Labels{"other", "other"}
			}
			h.blocked[key]++
		}
	}
	empty := len(h.clients) == 0
	h.mu.Unlock()
	if empty {
		return
	}
	payload, err := json.Marshal(value)
	if err != nil {
		return
	}
	frame := fmt.Appendf(nil, "event: %s\ndata: %s\n\n", kind, payload)
	h.mu.Lock()
	defer h.mu.Unlock()
	for client := range h.clients {
		select {
		case client <- frame:
		default:
			// Disconnect a lagging consumer.
			h.removeLocked(client)
		}
	}
}

func (h *Hub) removeLocked(ch chan []byte) {
	if meta, ok := h.clients[ch]; ok {
		delete(h.clients, ch)
		close(meta.disconnected)
		close(ch)
	}
}

func (h *Hub) DisconnectSession(sessionID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch, meta := range h.clients {
		if sessionID != "" && meta.sessionID == sessionID {
			h.removeLocked(ch)
		}
	}
}

func (h *Hub) DisconnectUser(username string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch, meta := range h.clients {
		if username != "" && meta.username == username {
			h.removeLocked(ch)
		}
	}
}

type streamCheckKey struct{}

// WithStreamCheck rechecks authorization after registration, before the first
// write. A concurrent revocation must either fail this check or see the client.
func WithStreamCheck(r *http.Request, check func() bool) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), streamCheckKey{}, check))
}

func (h *Hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.ServeStream(w, r, "", "")
}

func (h *Hub) ServeStream(w http.ResponseWriter, r *http.Request, username, sessionID string) {
	client := make(chan []byte, 32)
	disconnected := make(chan struct{})
	h.mu.Lock()
	h.clients[client] = clientMeta{username, sessionID, disconnected}
	h.mu.Unlock()
	defer func() { h.mu.Lock(); h.removeLocked(client); h.mu.Unlock() }()
	if check, ok := r.Context().Value(streamCheckKey{}).(func() bool); ok && !check() {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	rc := http.NewResponseController(w)
	write := func(frame []byte) bool {
		// A closed buffered channel can still yield queued sensitive frames.
		select {
		case <-disconnected:
			return false
		case <-r.Context().Done():
			return false
		default:
		}
		_ = rc.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, err := w.Write(frame)
		return err == nil && rc.Flush() == nil
	}
	if !write([]byte(": connected\n\n")) {
		return
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case <-h.done:
			return
		case msg, ok := <-client:
			if !ok || !write(msg) {
				return
			}
		}
	}
}
