package api

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mogate/internal/fleet"
	"mogate/internal/model"
)

func TestFleetCrowdSecRoundTrip(t *testing.T) {
	hub, edge := setup(t), setup(t)
	var pulls, downloads atomic.Int32
	var outage, blockWS atomic.Bool
	lapi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "hub-only" || r.URL.Path != "/v1/decisions/stream" {
			t.Error("unexpected LAPI request")
			w.WriteHeader(403)
			return
		}
		pulls.Add(1)
		io.WriteString(w, `{"new":[{"id":45,"scope":"Range","value":"127.0.0.0/24","type":"ban","duration":"1h"}]}`)
	}))
	t.Cleanup(lapi.Close)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/fleet/crowdsec" {
			downloads.Add(1)
			if outage.Load() {
				w.WriteHeader(503)
				return
			}
		}
		if r.URL.Path == "/api/v1/fleet/stream" && blockWS.Load() {
			w.WriteHeader(502)
			return
		}
		hub.s.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	t.Cleanup(hub.s.CloseFleetStreams)
	n := joinPeer(hub, "edge")
	cfg := model.FleetAgentConfig{HubURL: server.URL, HubCertPin: fmt.Sprintf("%x", sha256.Sum256(server.Certificate().Raw)), NodeID: n.NodeID, NodeToken: n.NodeToken}
	hub.call("PUT", "/sites/site-1", fmt.Sprintf(`{"node_id":%q,"listen_port":%d,"mode":"protect","engines":{"crowdsec":true}}`, n.NodeID, edge.port), 200)
	path := filepath.Join(t.TempDir(), "hub.jsonl")
	hub.call("PUT", "/engines/crowdsec", fmt.Sprintf(`{"enabled":true,"lapi_url":%q,"api_key":"hub-only","poll_interval_sec":600,"log_feedback_enabled":true,"log_file_path":%q}`, lapi.URL, path), 200)
	snap := fleetCall[model.FleetSnapshot](hub, n, "GET", "/fleet/snapshot", nil, 200)
	if snap.CrowdSec != (model.CrowdSecConfig{}) {
		t.Fatal("local credentials in policy")
	}
	fleetCall[any](hub, fleetPeer{}, "GET", "/fleet/crowdsec", nil, 401)
	edge.s.SetFleetManaged(&cfg)
	worker, err := fleet.NewAgent(fleet.AgentOptions{Config: cfg, HeartbeatInterval: 100 * time.Millisecond, EventFlushInterval: 50 * time.Millisecond, ApplySnapshot: edge.s.ApplyFleetSnapshot, ApplyCrowdSec: edge.s.pipeline.ApplyFleetCrowdSec, Observations: edge.s.FleetObservations})
	if err != nil {
		t.Fatal(err)
	}
	worker.Start(t.Context())
	t.Cleanup(worker.Close)
	wait := func(what string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(6 * time.Second)
		for !ok() {
			if time.Now().After(deadline) {
				t.Fatalf("waiting for %s: %+v", what, edge.s.pipeline.CrowdSecStatus())
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	wait("WSS and decision acknowledgement", func() bool {
		row := hub.call("GET", "/engines", "", 200)["crowdsec"].(map[string]any)["nodes"].([]any)[0].(map[string]any)
		return hub.s.fleetStreams.connected(n.NodeID) && row["status"] == "running" && row["last_sync"] != nil
	})
	if pulls.Load() != 1 || downloads.Load() != 1 {
		t.Fatal("duplicate poll or download", pulls.Load(), downloads.Load())
	}
	edge.probe("/blocked", 403)
	if err := edge.s.Reload(); err != nil {
		t.Fatal(err)
	}
	edge.probe("/still-blocked", 403)
	worker.EnqueueEvent(model.AttackEvent{Engine: "cc", SiteID: "site-1", ClientIP: "192.0.2.7", Action: "blocked", RuleID: "feedback", RequestBody: "private-body"})
	worker.EnqueueEvent(model.AttackEvent{Engine: "crowdsec", SiteID: "site-1", ClientIP: "192.0.2.8", Action: "blocked"})
	wait("feedback on hub", func() bool {
		data, _ := os.ReadFile(path)
		return strings.Contains(string(data), "192.0.2.7")
	})
	outage.Store(true)
	created := time.Now().UTC().Add(-time.Minute)
	if err := hub.s.pipeline.ReplaceDecisions([]model.Decision{{ID: "46", Type: "captcha", Value: "127.0.0.1", Duration: "5m", CreatedAt: created}}); err != nil {
		t.Fatal(err)
	}
	wait("failed download", func() bool { return edge.s.pipeline.CrowdSecStatus().Status == "degraded" })
	edge.probe("/keep", 403)
	blockWS.Store(true)
	hub.s.fleetStreams.forget(n.NodeID)
	outage.Store(false)
	wait("HTTPS fallback", func() bool {
		d := edge.s.pipeline.Decisions()
		return len(d) == 1 && d[0].ID == "46" && d[0].CreatedAt.Equal(created) && edge.s.pipeline.CrowdSecStatus().Status == "running"
	})
	edge.probe("/verify", 429)
	if err := hub.s.pipeline.ReplaceDecisions(nil); err != nil {
		t.Fatal(err)
	}
	wait("empty set", func() bool { return len(edge.s.pipeline.Decisions()) == 0 })
	edge.probe("/cleared", 200)
	hub.call("PUT", "/engines/crowdsec", `{"enabled":false}`, 200)
	wait("disabled", func() bool { return edge.s.pipeline.CrowdSecStatus().Status == "disabled" })
	data, err := os.ReadFile(path)
	if err != nil || strings.Count(string(data), "\n") != 1 || strings.Contains(string(data), "private-body") {
		t.Fatal("feedback duplicated or unfiltered", err)
	}
	if pulls.Load() != 1 {
		t.Fatal("agent polled LAPI")
	}
}

func TestFleetCrowdSecIgnoresLegacyCredentials(t *testing.T) {
	edge := setup(t)
	cfg := model.FleetAgentConfig{NodeID: "old"}
	edge.s.SetFleetManaged(&cfg)
	cs := model.CrowdSecConfig{Enabled: true, LAPIURL: "http://127.0.0.1:8081", APIKey: "legacy-secret", PollIntervalSec: 10, LogFeedbackEnabled: true, LogFilePath: filepath.Join(t.TempDir(), "local.jsonl")}
	if err := edge.s.Store.SaveEngine("crowdsec", cs); err != nil {
		t.Fatal(err)
	}
	if err := edge.s.Reload(); err != nil {
		t.Fatal(err)
	}
	if edge.s.pipeline.CrowdSecStatus().Status != "disabled" {
		t.Fatal("managed startup ran local LAPI")
	}
	snapshot, err := edge.s.fleetSnapshot(nil, model.FleetNode{ID: "old"})
	if err != nil {
		t.Fatal(err)
	}
	snap := snapshot.(model.FleetSnapshot)
	snap.SHA256 = ""
	snap.CrowdSec = cs
	if err := edge.s.ApplyFleetSnapshot(snap); err != nil {
		t.Fatal(err)
	}
	var stored model.CrowdSecConfig
	if err := edge.s.Store.Engine("crowdsec", &stored); err != nil || stored.Enabled || stored.APIKey != "" || stored.LogFeedbackEnabled || stored.LogFilePath != "" {
		t.Fatal("persisted legacy credentials or feedback", err)
	}
	status := edge.call("GET", "/engines", "", 200)["crowdsec"].(map[string]any)
	if status["fleet_managed"] != true || status["status"] != "disabled" {
		t.Fatal(status)
	}
	edge.call("PUT", "/engines/crowdsec", `{"enabled":true}`, 403)
	edge.call("DELETE", "/engines/crowdsec/decisions/1", "", 403)
}
