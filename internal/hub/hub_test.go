package hub

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestFanoutAndCompleteTick(t *testing.T) {
	h := New()
	server := httptest.NewServer(h)
	defer server.Close()
	defer h.Close()
	client := http.Client{Timeout: 6 * time.Second}
	var readers []*bufio.Scanner
	for range 2 {
		resp, err := client.Get(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		readers = append(readers, bufio.NewScanner(resp.Body))
	}
	h.Record(true, time.Millisecond)
	h.Record(false, 3*time.Millisecond)
	if tick, avg := h.Current(); tick.QPS != 1 || tick.BlockedPS != .5 || avg != 2 {
		t.Fatal(tick, avg)
	}
	h.Publish(model.AttackEvent{ID: "event-one", RawRequest: "private detail"})
	for _, r := range readers {
		var live, metrics bool
		for r.Scan() {
			switch r.Text() {
			case "event: attack_event":
				live = r.Scan() && strings.Contains(r.Text(), "event-one") && !strings.Contains(r.Text(), "private detail")
			case "event: metrics_tick":
				var tick model.MetricsTick
				if !r.Scan() || json.Unmarshal([]byte(strings.TrimPrefix(r.Text(), "data: ")), &tick) != nil || tick.QPS < 0.9 || tick.BlockedPS < 0.45 || tick.MemoryRSSMB <= 0 || tick.Timestamp.IsZero() {
					t.Fatalf("invalid tick %s", r.Text())
				}
				metrics = true
			}
			if live && metrics {
				break
			}
		}
		if !live || !metrics {
			t.Fatalf("incomplete SSE messages, err %v", r.Err())
		}
	}
}

func TestSlowReaderDoesNotBlock(t *testing.T) {
	h := New()
	defer h.Close()
	client := make(chan []byte, 1)
	h.mu.Lock()
	h.clients[client] = clientMeta{disconnected: make(chan struct{})}
	h.mu.Unlock()
	for range 100 {
		h.Publish(model.AttackEvent{ID: "event"})
	}
	<-client
	if _, ok := <-client; ok {
		t.Fatal("slow client still subscribed")
	}
}

func TestDisconnectScopeAndConcurrentFanout(t *testing.T) {
	h := New()
	defer h.Close()
	open := func(user, sid string) <-chan struct{} {
		t.Helper()
		done := make(chan struct{})
		ready := make(chan struct{})
		r := WithStreamCheck(httptest.NewRequest("GET", "/", nil), func() bool {
			close(ready)
			return true
		})
		go func() {
			defer close(done)
			h.ServeStream(httptest.NewRecorder(), r, user, sid)
		}()
		<-ready
		return done
	}
	closed := func(done <-chan struct{}) {
		t.Helper()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("stream remained connected")
		}
	}
	first, second := open("alice", "a"), open("alice", "a")
	other, bob := open("alice", "b"), open("bob", "c")
	published := make(chan struct{})
	go func() {
		defer close(published)
		for range 16 {
			h.Publish(model.AttackEvent{ID: "live"})
		}
	}()
	h.DisconnectSession("a")
	h.DisconnectSession("a")
	closed(first)
	closed(second)
	<-published
	h.mu.Lock()
	remaining := len(h.clients)
	h.mu.Unlock()
	if remaining != 2 {
		t.Fatalf("expected two other streams, got %d", remaining)
	}
	h.DisconnectUser("alice")
	closed(other)
	h.mu.Lock()
	remaining = len(h.clients)
	h.mu.Unlock()
	if remaining != 1 {
		t.Fatal("another account's stream was disconnected")
	}
	h.DisconnectUser("bob")
	closed(bob)
}

func TestStreamCheckBeforeFirstWrite(t *testing.T) {
	h := New()
	defer h.Close()
	w := httptest.NewRecorder()
	r := WithStreamCheck(httptest.NewRequest("GET", "/", nil), func() bool {
		h.DisconnectSession("revoked")
		return false
	})
	h.ServeStream(w, r, "alice", "revoked")
	if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), ": connected") {
		t.Fatal("a revoked session completed the stream handshake")
	}
}
