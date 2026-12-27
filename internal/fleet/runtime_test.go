package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestRuntimeLegacyHeartbeat(t *testing.T) {
	var beats atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkAuth(t, r)
		var req map[string]any
		if r.URL.Path != "/api/v1/fleet/heartbeat" || json.NewDecoder(r.Body).Decode(&req) != nil {
			t.Error("unexpected request")
		}
		if beats.Add(1) == 1 {
			if _, present := req["runtime_capable"]; present {
				t.Error("advertised monitoring without callback")
			}
			reply(w, model.FleetHeartbeatResponse{RuntimeQueries: []model.FleetRuntimeQuery{{ID: "q", SiteID: "s"}}})
			return
		}
		if req["runtime_capable"] != true {
			t.Error("missing monitoring capability")
		}
		reply(w, map[string]int{"desired_revision": 0}) // Previous Hub version.
	}))
	t.Cleanup(s.Close)
	for _, opts := range []AgentOptions{{}, {RuntimeReport: func(context.Context, model.FleetRuntimeQuery) (any, error) {
		t.Error("unsolicited runtime report")
		return nil, nil
	}}} {
		a := testAgent(t, s.URL, opts)
		if err := a.heartbeat(t.Context()); err != nil || len(a.queries) != 0 {
			t.Fatal("unexpected legacy heartbeat result", err)
		}
	}
}

func TestRuntimeQueryLimits(t *testing.T) {
	var uploads atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uploads.Add(1)
		reply(w, struct{}{})
	}))
	t.Cleanup(s.Close)
	a := testAgent(t, s.URL, AgentOptions{
		RuntimeReport: func(ctx context.Context, q model.FleetRuntimeQuery) (any, error) {
			if q.ID == "error" {
				return nil, errors.New("private log contents")
			}
			return map[string]string{"payload": strings.Repeat("x", 1<<20)}, nil
		},
	})
	if a.uploadRuntime(t.Context(), model.FleetRuntimeQuery{ID: "error"}) ||
		a.uploadRuntime(t.Context(), model.FleetRuntimeQuery{ID: "large"}) || uploads.Load() != 0 {
		t.Fatal("uploaded an invalid report")
	}
	a.enqueueRuntime([]model.FleetRuntimeQuery{{ID: "q"}, {SiteID: "s"}, {ID: "q", SiteID: "s", Keyword: strings.Repeat("x", 513)}})
	if len(a.queries) != 0 {
		t.Fatal("accepted a malformed query")
	}
	queries := make([]model.FleetRuntimeQuery, 12)
	for i := range queries {
		queries[i] = model.FleetRuntimeQuery{ID: fmt.Sprint(i), SiteID: "s"}
	}
	a.enqueueRuntime(queries)
	a.enqueueRuntime(queries)
	if len(a.queries) != 8 || cap(a.queries) != 8 {
		t.Fatal("unbounded monitor queue")
	}
	for i := range 8 {
		if <-a.queries != queries[i] {
			t.Fatal("unexpected query order")
		}
	}
}

func TestRuntimeWorkerIndependentOfSync(t *testing.T) {
	query := model.FleetRuntimeQuery{ID: "q1", SiteID: "web", Logs: true, Keyword: "/hello", Status: 200, Limit: 23}
	var stalled atomic.Bool
	started, stopped := make(chan struct{}), make(chan struct{})
	synced, events := make(chan struct{}, 1), make(chan struct{}, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/fleet/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		checkAuth(t, r)
		var req model.FleetHeartbeatRequest
		if json.NewDecoder(r.Body).Decode(&req) != nil || !req.RuntimeCapable || req.LastError != "" {
			t.Error("bad heartbeat")
		}
		if !stalled.Load() {
			reply(w, model.FleetHeartbeatResponse{RuntimeQueries: []model.FleetRuntimeQuery{query}})
			return
		}
		reply(w, model.FleetHeartbeatResponse{DesiredRevision: 1})
	})
	mux.HandleFunc("POST /api/v1/fleet/runtime", func(w http.ResponseWriter, r *http.Request) {
		checkAuth(t, r)
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != `{"id":"q1","sample":42}` || r.URL.RawQuery != "" {
			t.Error("incorrect runtime report")
		}
		if stalled.Swap(true) {
			t.Error("overlapping uploads")
			return
		}
		close(started)
		<-r.Context().Done()
		close(stopped)
	})
	mux.HandleFunc("GET /api/v1/fleet/snapshot", func(w http.ResponseWriter, r *http.Request) {
		snap := model.FleetSnapshot{NodeID: "agent", Revision: 1}
		snap.SHA256, _ = SnapshotDigest(snap)
		reply(w, snap)
	})
	mux.HandleFunc("POST /api/v1/fleet/events", func(w http.ResponseWriter, r *http.Request) {
		events <- struct{}{}
		reply(w, struct{}{})
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	a := testAgent(t, s.URL, AgentOptions{
		HeartbeatInterval: 25 * time.Millisecond, EventFlushInterval: 25 * time.Millisecond,
		RuntimeReport: func(ctx context.Context, q model.FleetRuntimeQuery) (any, error) {
			if q != query {
				t.Error("wrong site or filter")
			}
			return map[string]any{"id": q.ID, "sample": 42}, nil
		},
		ApplySnapshot: func(s model.FleetSnapshot) error {
			synced <- struct{}{}
			return nil
		},
	})
	a.Start(t.Context())
	receive(t, started)
	a.EnqueueEvent(model.AttackEvent{ID: "event"})
	receive(t, events)
	receive(t, synced)
	a.Close()
	receive(t, stopped)
	if a.appliedRevision != 1 {
		t.Fatal("runtime upload blocked policy application")
	}
}
