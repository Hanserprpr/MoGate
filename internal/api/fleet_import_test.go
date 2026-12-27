package api

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"

	"mogate/internal/model"
)

const fleetImportPath = "/fleet/import-nginx"

func TestFleetImportNginx(t *testing.T) {
	f := setup(t)
	edge, other := joinPeer(f, "edge"), joinPeer(f, "other")
	before, err := f.s.Store.Sites()
	if err != nil {
		t.Fatal(err)
	}
	rev, err := f.s.Store.PolicyRevision()
	if err != nil {
		t.Fatal(err)
	}
	binding := model.Site{NodeID: edge.NodeID, Domains: []string{"localhost"}, ListenPort: 8443, ListenAddresses: []string{"192.0.2.7"}, TLSEnabled: true}
	preview := model.FleetImportRequest{DryRun: true, Sites: []model.Site{binding, binding}}
	pre := fleetCall[model.FleetImportResponse](f, edge, "POST", fleetImportPath, preview, 200)
	if !pre.DryRun || pre.NodeID != edge.NodeID || pre.Imported != 0 || pre.PolicyRevision != rev || !slices.Equal(pre.Conflicts, []int{1}) {
		t.Fatal("incorrect preflight response", pre)
	}
	cert, key := testAlertCertificate(t)
	site := binding
	site.ID, site.Name, site.CertPEM, site.KeyPEM = "site-1", "portal", cert, key
	site.Upstream, site.Mode = "http://127.0.0.1:9000", "protect"
	site.Requests24h, site.AuthGate.PasswordHash, site.CertIssuer = 42, "forged", "forged"
	site.ImportReview = []string{"gateway.conf:3 include"}
	commit := model.FleetImportRequest{Sites: []model.Site{site}}
	raw, _ := json.Marshal(commit)
	w := fleetRequest(f.s, edge, "POST", fleetImportPath, raw)
	if w.Code != 200 || bytes.Contains(w.Body.Bytes(), []byte("PRIVATE KEY")) || bytes.Contains(w.Body.Bytes(), []byte("key_pem")) {
		t.Fatal("unexpected import response or unredacted key", w.Code)
	}
	var env struct{ Data model.FleetImportResponse }
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil || env.Data.Imported != 1 ||
		env.Data.DryRun || env.Data.PolicyRevision != rev+1 || env.Data.NodeID != edge.NodeID || env.Data.Conflicts == nil {
		t.Fatal(env, err)
	}
	after, err := f.s.Store.Sites()
	if err != nil || len(after) != len(before)+1 {
		t.Fatal("site count", len(after), err)
	}
	saved := after[len(before)]
	if saved.ID == site.ID || !strings.HasPrefix(saved.ID, "site-") || saved.NodeID != edge.NodeID || saved.Enabled ||
		saved.CertPEM != cert || saved.KeyPEM != key || saved.Mode != "protect" || saved.AuthGate.PasswordHash != "" ||
		saved.Requests24h != 0 || saved.CertIssuer == "forged" || !saved.Engines.Coraza || !slices.Equal(saved.ImportReview, site.ImportReview) {
		t.Fatal("import did not preserve routing or reset untrusted fields")
	}
	for _, peer := range []fleetPeer{edge, other} {
		snapshot := fleetCall[model.FleetSnapshot](f, peer, "GET", "/fleet/snapshot", nil, 200)
		found := false
		for _, s := range snapshot.Sites {
			if s.ID == saved.ID {
				found = true
				if s.Enabled || s.NodeID != "" || s.KeyPEM != key {
					t.Fatal("invalid site in owner snapshot")
				}
			}
		}
		if found != (peer.NodeID == edge.NodeID) {
			t.Fatal("snapshot ownership mismatch")
		}
	}
	if !heartbeat(f, edge, model.FleetHeartbeatRequest{AppliedRevision: rev}).SyncRequired {
		t.Fatal("import did not trigger sync")
	}
	audit, err := f.s.Store.AuditLogs(1, 10, "fleet.node.import.nginx", "")
	if err != nil || audit.Total != 1 || audit.Items[0].Target != edge.NodeID {
		t.Fatal("incorrect import audit", err)
	}
	view, _ := json.Marshal([]any{audit, f.call("GET", "/sites", "", 200)})
	if bytes.Contains(view, []byte("PRIVATE KEY")) || bytes.Contains(view, []byte(edge.NodeToken)) {
		t.Fatal("console or audit leaked a secret")
	}
	// Recheck after a successful import. One conflicting row must abort all
	// new sites, including an otherwise valid first item.
	first := site
	first.ListenPort++
	fleetCall[any](f, edge, "POST", fleetImportPath, model.FleetImportRequest{Sites: []model.Site{first, site}}, 409)
	if got, _ := f.s.Store.Sites(); len(got) != len(after) {
		t.Fatal("conflicting batch partially committed")
	}
	if current, _ := f.s.Store.PolicyRevision(); current != rev+1 {
		t.Fatal("conflict bumped revision")
	}
	preview.Sites = []model.Site{binding}
	if resp := fleetCall[model.FleetImportResponse](f, edge, "POST", fleetImportPath, preview, 200); !slices.Equal(resp.Conflicts, []int{0}) {
		t.Fatal("disabled site failed to reserve its listener")
	}
	preview.Sites[0].NodeID = other.NodeID
	if resp := fleetCall[model.FleetImportResponse](f, other, "POST", fleetImportPath, preview, 200); len(resp.Conflicts) != 0 {
		t.Fatal("another node's listener caused a conflict")
	}
	site.NodeID, site.ID = "*", "global"
	if err := f.s.Store.SaveSite(site); err != nil {
		t.Fatal(err)
	}
	if resp := fleetCall[model.FleetImportResponse](f, other, "POST", fleetImportPath, preview, 200); !slices.Equal(resp.Conflicts, []int{0}) {
		t.Fatal("global site not reserved")
	}
}

func TestFleetImportNginxGuards(t *testing.T) {
	f := setup(t)
	edge, other := joinPeer(f, "edge"), joinPeer(f, "other")
	call := func(peer fleetPeer, site model.Site, status int) {
		t.Helper()
		fleetCall[any](f, peer, "POST", fleetImportPath, model.FleetImportRequest{Sites: []model.Site{site}}, status)
	}
	site := model.Site{Name: "edge", Domains: []string{"edge.test"}, ListenPort: 8081, Upstream: "http://app"}
	pre := fleetCall[model.FleetImportResponse](f, edge, "POST", fleetImportPath, model.FleetImportRequest{DryRun: true, Sites: []model.Site{}}, 200)
	if !pre.DryRun || pre.Conflicts == nil || pre.Imported != 0 {
		t.Fatal("empty preflight", pre)
	}
	fleetCall[any](f, edge, "POST", fleetImportPath, map[string]any{"sites": []model.Site{site}}, 400)
	fleetCall[any](f, edge, "POST", fleetImportPath, map[string]any{"sites": []model.Site{site}, "dry_run": nil}, 400)
	for _, wrong := range []fleetPeer{{}, {NodeID: edge.NodeID, NodeToken: other.NodeToken}, {NodeID: edge.NodeID, NodeToken: f.token}} {
		call(wrong, site, 401)
	}
	for _, target := range []string{"local", "*", other.NodeID} {
		forged := site
		forged.NodeID = target
		call(edge, forged, 403)
	}
	on := site
	on.Enabled = true
	call(edge, on, 403)
	fleetCall[any](f, edge, "POST", fleetImportPath, model.FleetImportRequest{}, 400)
	fleetCall[any](f, edge, "POST", fleetImportPath, model.FleetImportRequest{Sites: make([]model.Site, model.FleetImportMaxSites+1)}, 400)
	if w := fleetRequest(f.s, edge, "POST", fleetImportPath, make([]byte, model.FleetImportMaxBytes+1)); w.Code != 413 {
		t.Fatal("oversized request", w.Code)
	}
	for _, change := range []func(*model.Site){
		func(s *model.Site) { s.TLSEnabled = true; s.KeyPEM = "private"; s.CertPEM = "invalid" },
		func(s *model.Site) { s.KeyPEM = "private" },
		func(s *model.Site) { s.Mode = "bypass" },
		func(s *model.Site) { s.ListenPort = 65536 },
		func(s *model.Site) { s.Upstream = "not a URL" },
		func(s *model.Site) { s.Web = &model.WebConfig{Modules: []string{"module"}} },
	} {
		invalid := site
		change(&invalid)
		call(edge, invalid, 400)
	}
	f.s.SetFleetManaged(&model.FleetAgentConfig{NodeID: "managed"})
	call(edge, site, 403)
	f.s.SetFleetManaged(nil)
	f.call("DELETE", "/fleet/nodes/"+edge.NodeID, "", 200)
	call(edge, site, 401)
}

func TestFleetImportNginxConcurrent(t *testing.T) {
	f := setup(t)
	edge := joinPeer(f, "edge")
	req := model.FleetImportRequest{Sites: []model.Site{{Name: "portal", Domains: []string{"portal.test"}, ListenPort: 8081, Upstream: "http://app"}}}
	raw, _ := json.Marshal(req)
	var wg sync.WaitGroup
	codes := make(chan int, 4)
	for range cap(codes) {
		wg.Go(func() { codes <- fleetRequest(f.s, edge, "POST", fleetImportPath, raw).Code })
	}
	wg.Wait()
	close(codes)
	var count int
	for code := range codes {
		if code == 200 {
			count++
		} else if code != 409 {
			t.Fatalf("concurrent submission: %d", code)
		}
	}
	if count != 1 {
		t.Fatal("expected exactly one import", count)
	}
}
