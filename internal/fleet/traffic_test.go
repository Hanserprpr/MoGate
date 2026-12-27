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

func TestTrafficCatchupAndRetry(t *testing.T) {
	now := time.Now()
	minute := now.Truncate(time.Minute).Unix()
	reports := make(chan model.FleetTrafficReport, 8)
	var retry atomic.Bool
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkAuth(t, r)
		var v model.FleetTrafficReport
		if r.Method != "POST" || r.URL.Path != "/api/v1/fleet/traffic" || json.NewDecoder(r.Body).Decode(&v) != nil {
			t.Error("wrong traffic payload")
		}
		reports <- v
		if v.Complete && !retry.Swap(true) {
			w.WriteHeader(503)
			return
		}
		reply(w, struct{}{})
	}))
	t.Cleanup(hub.Close)
	full := minute - 7*24*3600
	var starts []int64
	a := testAgent(t, hub.URL, AgentOptions{
		TrafficPage: func(ctx context.Context, since, before int64, site string, limit int) ([]model.FleetTrafficBucket, error) {
			if limit != 513 {
				t.Fatal(limit)
			}
			starts = append(starts, since)
			switch len(starts) {
			case 1:
				rows := make([]model.FleetTrafficBucket, 513)
				for i := range rows {
					rows[i] = model.FleetTrafficBucket{Minute: minute, SiteID: fmt.Sprintf("site-%04d", 999-i), Requests: 2, Blocked: 1, LatencyNS: 100}
				}
				return rows, nil
			case 2, 3:
				if before != minute || site != "site-0488" {
					t.Fatalf("lost cursor %d %s", before, site)
				}
				return []model.FleetTrafficBucket{{Minute: minute, SiteID: "site-0487", Requests: 3}}, nil
			default:
				return []model.FleetTrafficBucket{}, nil
			}
		},
	})
	var p trafficProgress
	a.trafficRevision.Store(42)
	if a.exportTraffic(t.Context(), &p, now) == nil {
		t.Fatal("ignored temporary error")
	}
	first, failed := receive(t, reports), receive(t, reports)
	if first.Revision != 42 || first.Complete || len(first.Buckets) != 512 || !failed.Complete || len(failed.Buckets) != 1 || !p.lastComplete.IsZero() {
		t.Fatal("wrong progress")
	}
	if err := a.exportTraffic(t.Context(), &p, now); err != nil {
		t.Fatal(err)
	}
	second := receive(t, reports)
	if !second.Complete || len(second.Buckets) != 1 || second.Buckets[0] != failed.Buckets[0] {
		t.Fatal(second)
	}
	if starts[0] != full || starts[1] != full || starts[2] != full {
		t.Fatal(starts)
	}
	if err := a.exportTraffic(t.Context(), &p, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	empty := receive(t, reports)
	if !empty.Complete || empty.Buckets == nil || len(empty.Buckets) != 0 || starts[3] != minute-120 {
		t.Fatal(empty, starts)
	}
	if err := a.exportTraffic(t.Context(), &p, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if starts[4] != full+120 {
		t.Fatal("missing reconnect backfill", starts)
	}
}

func TestTrafficUploadSize(t *testing.T) {
	received := make(chan model.FleetTrafficReport, 4)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var report model.FleetTrafficReport
		if r.ContentLength > 1<<20 || json.NewDecoder(r.Body).Decode(&report) != nil {
			t.Error("invalid report size")
		}
		received <- report
		reply(w, struct{}{})
	}))
	t.Cleanup(s.Close)
	a := testAgent(t, s.URL, AgentOptions{})
	report := model.FleetTrafficReport{Revision: 7, Complete: true, Buckets: make([]model.FleetTrafficBucket, 512)}
	for i := range report.Buckets {
		report.Buckets[i].SiteID = strings.Repeat("<", 512)
	}
	if err := a.uploadTraffic(t.Context(), report); err != nil {
		t.Fatal(err)
	}
	first, second := receive(t, received), receive(t, received)
	if first.Complete || !second.Complete || len(first.Buckets)+len(second.Buckets) != 512 {
		t.Fatal("complete flag sent too early")
	}
}

func TestTrafficRequiresCapabilityAndAppliedRevision(t *testing.T) {
	var capable atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/fleet/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		reply(w, model.FleetHeartbeatResponse{TrafficEnabled: capable.Load(), DesiredRevision: 1})
	})
	mux.HandleFunc("GET /api/v1/fleet/snapshot", func(w http.ResponseWriter, r *http.Request) {
		snap := model.FleetSnapshot{NodeID: "agent", Revision: 1}
		snap.SHA256, _ = SnapshotDigest(snap)
		reply(w, snap)
	})
	hub := httptest.NewServer(mux)
	t.Cleanup(hub.Close)
	fail := true
	a := testAgent(t, hub.URL, AgentOptions{
		TrafficPage: func(context.Context, int64, int64, string, int) ([]model.FleetTrafficBucket, error) {
			t.Error("unexpected read")
			return nil, nil
		},
		ApplySnapshot: func(model.FleetSnapshot) error {
			if fail {
				return errors.New("bind conflict")
			}
			return nil
		},
	})
	capable.Store(true)
	if a.heartbeat(t.Context()) == nil || len(a.traffic) != 0 {
		t.Fatal("reported failed snapshot")
	}
	fail = false
	capable.Store(false)
	if err := a.heartbeat(t.Context()); err != nil || a.appliedRevision != 1 || len(a.traffic) != 0 {
		t.Fatal("reported to legacy hub", err)
	}
	capable.Store(true)
	for range 3 {
		if err := a.heartbeat(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if len(a.traffic) != 1 || a.trafficRevision.Load() != 1 {
		t.Fatal("missing or repeated work")
	}
	capable.Store(false)
	if err := a.heartbeat(t.Context()); err != nil || a.trafficRevision.Load() != 0 {
		t.Fatal("capability removal not applied", err)
	}
}

func TestTrafficWorkerIndependentOfSync(t *testing.T) {
	var stalled atomic.Bool
	started, stopped := make(chan struct{}), make(chan struct{})
	synced, events := make(chan struct{}, 1), make(chan struct{}, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/fleet/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		rev := int64(1)
		if stalled.Load() {
			rev = 2
		}
		reply(w, model.FleetHeartbeatResponse{TrafficEnabled: true, DesiredRevision: rev})
	})
	mux.HandleFunc("GET /api/v1/fleet/snapshot", func(w http.ResponseWriter, r *http.Request) {
		snap := model.FleetSnapshot{NodeID: "agent", Revision: 2}
		snap.SHA256, _ = SnapshotDigest(snap)
		reply(w, snap)
	})
	mux.HandleFunc("POST /api/v1/fleet/traffic", func(w http.ResponseWriter, r *http.Request) {
		checkAuth(t, r)
		io.Copy(io.Discard, r.Body)
		if stalled.Swap(true) {
			t.Error("concurrent uploads")
			return
		}
		close(started)
		<-r.Context().Done()
		close(stopped)
	})
	mux.HandleFunc("POST /api/v1/fleet/events", func(w http.ResponseWriter, r *http.Request) {
		select {
		case events <- struct{}{}:
		default:
		}
		reply(w, struct{}{})
	})
	hub := httptest.NewServer(mux)
	t.Cleanup(hub.Close)
	a := testAgent(t, hub.URL, AgentOptions{
		HeartbeatInterval: 20 * time.Millisecond, EventFlushInterval: 20 * time.Millisecond,
		TrafficPage: func(context.Context, int64, int64, string, int) ([]model.FleetTrafficBucket, error) {
			return []model.FleetTrafficBucket{}, nil
		},
		ApplySnapshot: func(model.FleetSnapshot) error { synced <- struct{}{}; return nil },
	})
	a.appliedRevision = 1
	a.Start(t.Context())
	receive(t, started)
	a.EnqueueEvent(model.AttackEvent{ID: "event"})
	receive(t, events)
	receive(t, synced)
	a.Close()
	receive(t, stopped)
	if a.appliedRevision != 2 {
		t.Fatal("slow upload blocked policy sync")
	}
}
