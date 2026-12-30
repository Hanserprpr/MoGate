package api

import (
	"crypto/sha256"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mogate/internal/fleet"
	"mogate/internal/model"
)

const inventoryPath = "/api-shield/endpoints?site_id=site-1"

// Two independent proxy instances in the same test, joined via real TLS.
func TestFleetCollectionsRoundTrip(t *testing.T) {
	hub, edge := setup(t), setup(t)
	server := httptest.NewTLSServer(hub.s)
	t.Cleanup(server.Close)
	t.Cleanup(hub.s.CloseFleetStreams)
	n := joinPeer(hub, "edge")
	cfg := model.FleetAgentConfig{HubURL: server.URL, HubCertPin: fmt.Sprintf("%x", sha256.Sum256(server.Certificate().Raw)), NodeID: n.NodeID, NodeToken: n.NodeToken}
	hub.probe("/old", 200)
	hub.call("PUT", "/sites/site-1", fmt.Sprintf(`{"node_id":%q,"listen_port":%d,"dlp":{"enabled":true,"action":"mask","detect_phone":true,"errors_only":false}}`, n.NodeID, edge.port), 200)
	hub.call("PUT", "/api-shield/schemas/site-1", `{"routes":[{"method":"GET","path":"/api/courses/{id}"}]}`, 200)
	edge.s.SetFleetManaged(&cfg)
	worker, err := fleet.NewAgent(fleet.AgentOptions{Config: cfg, HeartbeatInterval: 80 * time.Millisecond, ApplySnapshot: edge.s.ApplyFleetSnapshot,
		RuntimeReport: edge.s.FleetRuntimeReport, Observations: edge.s.FleetObservations, Metrics: func() (float64, float64, float64, float64, int, model.DLPStats) {
			count, d := edge.s.FleetSnapshotMetrics()
			return 0, 0, 0, 0, count, d
		}})
	if err != nil {
		t.Fatal(err)
	}
	worker.Start(t.Context())
	t.Cleanup(worker.Close)
	wait := func(what string, ok func() bool) {
		t.Helper()
		until := time.Now().Add(6 * time.Second)
		for !ok() {
			if time.Now().After(until) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(30 * time.Millisecond)
		}
	}
	wait("policy", func() bool {
		node, err := hub.s.Store.FleetNode(n.NodeID)
		return err == nil && node.AppliedRevision > 0 && node.AppliedRevision == node.DesiredRevision
	})
	edge.probe("/api/courses/42?private=yes", 200)
	edge.probe("/api/courses/71", 200)
	edge.probe("/api/other", 200)
	if err := edge.s.pipeline.ReplaceDecisions([]model.Decision{{ID: "remote", Type: "ban", Value: "192.0.2.1"}}); err != nil {
		t.Fatal(err)
	}
	first := hub.call("GET", inventoryPath, "", 200)
	if first["state"] != "pending" || first["total"] != nil {
		t.Fatal(first)
	}
	wait("inventory", func() bool { return hub.call("GET", inventoryPath, "", 200)["state"] == "ready" })
	data := hub.call("GET", inventoryPath, "", 200)
	if data["total"] != float64(2) || data["shadow_count"] != float64(1) || strings.Contains(fmt.Sprint(data), "private") {
		t.Fatal(data)
	}
	filtered := hub.call("GET", inventoryPath+"&q=COURSES", "", 200)
	row := filtered["items"].([]any)[0].(map[string]any)
	if row["path_template"] != "/api/courses/:id" || row["requests"] != float64(2) || row["in_schema"] != true {
		t.Fatal(row)
	}
	if d := hub.call("GET", "/api-shield/endpoints?shadow_only=true", "", 200); d["total"] != float64(1) {
		t.Fatal(d)
	}
	wait("DLP", func() bool { return hub.call("GET", "/system/dlp/stats", "", 200)["inspected"] == float64(3) })
	if rows := hub.call("GET", "/engines", "", 200)["coraza"].(map[string]any)["nodes"].([]any); rows[0].(map[string]any)["state"] != "ready" {
		t.Fatal(rows)
	}
	const decisions = "/engines/crowdsec/decisions"
	wait("decisions", func() bool { return hub.call("GET", decisions+"?node_id="+n.NodeID, "", 200)["total"] == float64(1) })
	if len(hub.s.pipeline.Decisions()) != 0 {
		t.Fatal("remote decision changed hub enforcement")
	}
	hub.call("GET", decisions+"?node_id="+n.NodeID+"&offset=-100", "", 400)
	hub.call("DELETE", decisions+"/remote?node_id="+n.NodeID, "", 400)
}

func TestFleetInventoryScopeAndMerge(t *testing.T) {
	h := setup(t)
	a, b := joinPeer(h, "a"), joinPeer(h, "b")
	h.call("PUT", "/sites/site-1", `{"node_id":"*"}`, 200)
	h.probe("/api/item/9", 200)
	rev, _ := h.s.Store.PolicyRevision()
	hb := model.FleetHeartbeatRequest{AppliedRevision: rev, RuntimeCapable: true, CollectionsCapable: true}
	heartbeat(h, a, hb)
	heartbeat(h, b, model.FleetHeartbeatRequest{AppliedRevision: rev, RuntimeCapable: true})
	get := func() map[string]any { return h.call("GET", inventoryPath, "", 200) }
	if d := get(); d["state"] != "partial" || d["reporting_nodes"] != float64(1) {
		t.Fatal(d)
	}
	queries := heartbeat(h, a, hb).RuntimeQueries
	if len(queries) != 1 || queries[0].Collection != model.RuntimeInventory {
		t.Fatal(queries)
	}
	if len(heartbeat(h, b, model.FleetHeartbeatRequest{RuntimeCapable: true, AppliedRevision: rev}).RuntimeQueries) > 0 {
		t.Fatal("sent collection to legacy node")
	}
	e := endpointSample{"GET", "/api/item/:id", 4, 1, 403, time.Now().UTC().Add(time.Second)}
	payload := runtimeReport{ID: queries[0].ID, SiteID: "site-1", Revision: rev, Collection: &collectionReport{Kind: model.RuntimeInventory, Inventory: []endpointSample{e}}}
	fleetCall[any](h, b, "POST", "/fleet/runtime", payload, 409)
	payload.Collection.Inventory = append(payload.Collection.Inventory, e)
	fleetCall[any](h, a, "POST", "/fleet/runtime", payload, 400)
	payload.Collection.Inventory = payload.Collection.Inventory[:1]
	payload.Revision--
	fleetCall[any](h, a, "POST", "/fleet/runtime", payload, 400)
	payload.Revision++
	fleetCall[any](h, a, "POST", "/fleet/runtime", payload, 200)
	fleetCall[any](h, a, "POST", "/fleet/runtime", payload, 409)
	for range 2 {
		d := get()
		row := d["items"].([]any)[0].(map[string]any)
		if d["total"] != float64(1) || row["requests"] != float64(5) || row["blocked"] != float64(1) || row["last_status"] != float64(403) {
			t.Fatal(d)
		}
	}
	h.call("PUT", "/sites/site-1", fmt.Sprintf(`{"node_id":%q}`, b.NodeID), 200)
	check := func(state string) {
		t.Helper()
		if d := get(); d["state"] != state || d["total"] != nil || len(d["items"].([]any)) != 0 {
			t.Fatal(state, d)
		}
	}
	check("unsupported")
	heartbeat(h, b, hb)
	check("stale")
	hb.AppliedRevision, _ = h.s.Store.PolicyRevision()
	heartbeat(h, b, hb)
	check("pending")
	if _, err := h.s.Store.UpdateFleetNodeHeartbeat(b.NodeID, "", hb, time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	check("offline")
	h.call("DELETE", "/fleet/nodes/"+b.NodeID, "", 200)
	check("missing")
}

func TestFleetObservationsAndCoverage(t *testing.T) {
	f := setup(t)
	a, b := joinPeer(f, "a"), joinPeer(f, "b")
	f.call("PUT", "/sites/site-1", fmt.Sprintf(`{"node_id":%q,"health_check":{"enabled":true},"routes":[{"path":"/v2","upstreams":[{"url":"http://localhost:8002"}]}]}`, a.NodeID), 200)
	rev, _ := f.s.Store.PolicyRevision()
	status := func() map[string]any { return f.call("GET", "/sites", "", 200)["items"].([]any)[0].(map[string]any) }
	if status()["upstreams"].([]any)[0].(map[string]any)["unreported"] != true {
		t.Fatal("invented healthy probe")
	}
	exp := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	obs := model.SiteObservation{Probes: []model.ProbeObservation{{Healthy: false, LatencyMS: 37}, {Healthy: true, LatencyMS: 21}}, Certificate: &model.CertificateObservation{Status: "active", ExpiresAt: exp, Issuer: "test"}}
	hb := model.FleetHeartbeatRequest{AppliedRevision: rev, Observations: &model.FleetObservations{Sites: map[string]model.SiteObservation{"site-1": obs}}, DLPStats: model.DLPStats{Inspected: 12, Masked: 8, Blocked: 1, Truncated: 3, SkippedEncoding: 2, StrictBlocked: 1}}
	heartbeat(f, b, hb)
	if status()["upstreams"].([]any)[0].(map[string]any)["unreported"] != true {
		t.Fatal("wrong node supplied health")
	}
	heartbeat(f, a, hb)
	data := status()
	u := data["upstreams"].([]any)[0].(map[string]any)
	r := data["routes"].([]any)[0].(map[string]any)["upstreams"].([]any)[0].(map[string]any)
	if u["healthy"] != false || u["latency_ms"] != float64(37) || r["latency_ms"] != float64(21) {
		t.Fatal(data)
	}
	site, _ := f.s.Store.Site("site-1")
	site.AutoTLS = true
	v := observationView{server: f.s}
	if c := v.certificate(t.Context(), site, ""); c.Status != "active" || !c.ExpiringSoon || c.ExpiresAt != exp {
		t.Fatal(c)
	}
	for range 2 {
		heartbeat(f, a, hb)
		d := f.call("GET", "/system/dlp/stats", "", 200)
		if d["state"] != "ready" || d["inspected"] != float64(24) || d["masked"] != float64(16) || d["truncated"] != float64(6) || d["strict_blocked"] != float64(2) {
			t.Fatal(d)
		}
	}
	if _, err := f.s.Store.UpdateFleetNodeHeartbeat(a.NodeID, "", hb, time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if d := f.call("GET", "/system/dlp/stats", "", 200); d["state"] != "partial" || d["inspected"] != float64(12) {
		t.Fatal(d)
	}
	v = observationView{server: f.s}
	if c := v.certificate(t.Context(), site, ""); c.Status != "unavailable" || c.ExpiresAt != "" {
		t.Fatal(c)
	}
}

func TestFleetCollectionLimitsAndTrueZero(t *testing.T) {
	f := setup(t)
	n := joinPeer(f, "edge")
	f.call("PUT", "/sites/site-1", fmt.Sprintf(`{"node_id":%q}`, n.NodeID), 200)
	rev, _ := f.s.Store.PolicyRevision()
	hb := model.FleetHeartbeatRequest{AppliedRevision: rev, RuntimeCapable: true, CollectionsCapable: true}
	heartbeat(f, n, hb)
	f.call("GET", inventoryPath, "", 200)
	q := heartbeat(f, n, hb).RuntimeQueries[0]
	payload := runtimeReport{ID: q.ID, SiteID: q.SiteID, Revision: rev, Collection: &collectionReport{Kind: q.Collection}}
	fleetCall[any](f, n, "POST", "/fleet/runtime", payload, 200)
	if d := f.call("GET", inventoryPath, "", 200); d["state"] != "ready" || d["total"] != float64(0) {
		t.Fatal(d)
	}
	for i := 0; i < 10; i++ {
		f.call("GET", fmt.Sprintf("/engines/crowdsec/decisions?node_id=%s&offset=%d", n.NodeID, 100*i), "", 200)
	}
	if got := len(heartbeat(f, n, hb).RuntimeQueries); got != 8 {
		t.Fatal(got)
	}
	if got := len(heartbeat(f, n, hb).RuntimeQueries); got != 2 {
		t.Fatal(got)
	}
}

func TestFleetCollectionTransportBound(t *testing.T) {
	f := setup(t)
	f.s.SetFleetManaged(&model.FleetAgentConfig{NodeID: "edge"})
	q := model.FleetRuntimeQuery{ID: "test", SiteID: "site-1", Collection: model.RuntimeInventory}
	pre, err := f.s.FleetRuntimeReport(t.Context(), q)
	if err != nil || pre.(runtimeReport).Collection != nil || pre.(runtimeReport).Failure != "unavailable" {
		t.Fatal(pre, err)
	}
	f.s.fleetApplied.Store(1)
	for i := range 2000 {
		f.s.pipeline.RecordEndpoint(model.Site{ID: q.SiteID}, "GET", fmt.Sprintf("/%s/item-%d", strings.Repeat("a", 480), i), 200, false)
	}
	data, err := f.s.FleetRuntimeReport(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	c := data.(runtimeReport).Collection
	if !c.Limited || len(c.Inventory) == 0 || !c.valid(runtimeKey{collection: q.Collection}) {
		t.Fatal("oversize inventory not explicitly bounded")
	}
	c.Inventory[0].Path = "/course?secret=1"
	if c.valid(runtimeKey{collection: q.Collection}) {
		t.Fatal("accepted query string")
	}
	q.Logs = true
	if _, err := f.s.FleetRuntimeReport(t.Context(), q); err == nil {
		t.Fatal("mixed collection and log request")
	}
}
