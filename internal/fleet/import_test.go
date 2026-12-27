package fleet

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mogate/internal/model"
)

func importAgent(t *testing.T, handler http.HandlerFunc) model.FleetAgentConfig {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	return model.FleetAgentConfig{HubURL: server.URL, NodeID: "node-test", NodeToken: "token-test", HubCertPin: fmt.Sprintf("%x", sha256.Sum256(server.Certificate().Raw))}
}

func TestFleetImportPreviewPrivacy(t *testing.T) {
	cfg := importAgent(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/fleet/import-nginx" || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer token-test" || r.Header.Get("X-MoGate-Node-ID") != "node-test" {
			t.Error("incorrect node authentication or endpoint")
		}
		raw, err := io.ReadAll(r.Body)
		var req model.FleetImportRequest
		if err != nil || json.Unmarshal(raw, &req) != nil || len(req.Sites) != 2 || !req.DryRun {
			t.Error("expected a two-site preview")
			return
		}
		for _, s := range []string{"sensitive", "key_pem", "cert_pem", "token-test", "upstream", "routes"} {
			if strings.Contains(string(raw), s) {
				t.Errorf("preview disclosed %q", s)
			}
		}
		a, b := req.Sites[0], req.Sites[1]
		if a.NodeID != "node-test" || !a.HTTP3Enabled || !a.TLSEnabled || !a.ForceHTTPS || a.ListenPort != 443 || len(a.ListenAddresses) != 1 || len(a.Domains) != 1 || a.Web == nil || a.Web.RedirectPort != 80 || b.Stream == nil || b.Stream.Protocol != "udp" {
			t.Error("missing listener data")
		}
		reply(w, model.FleetImportResponse{NodeID: "node-test", DryRun: true, PolicyRevision: 3, Conflicts: []int{1}})
	})
	sites := []model.Site{
		{NodeID: cfg.NodeID, Domains: []string{"example.test"}, ListenPort: 443, ListenAddresses: []string{"127.0.0.1"}, TLSEnabled: true, HTTP3Enabled: true, ForceHTTPS: true, Web: &model.WebConfig{RedirectPort: 80, ClientCAPEM: "sensitive"}, CertPEM: "sensitive", KeyPEM: "sensitive", Upstream: "http://sensitive", Name: "sensitive"},
		{NodeID: cfg.NodeID, ListenPort: 5353, Stream: &model.StreamConfig{Protocol: "udp", Target: "sensitive:53"}},
	}
	got, err := ImportNginx(context.Background(), cfg, sites, true)
	if err != nil || len(got.Conflicts) != 1 || got.Conflicts[0] != 1 || sites[0].KeyPEM != "sensitive" {
		t.Fatal(got, err)
	}
}

func TestFleetImportRejectsBadReceipt(t *testing.T) {
	for _, raw := range []string{
		`{"node_id":"node-test","policy_revision":3,"imported":0,"conflicts":[]}`,
		`{"node_id":"other","policy_revision":3,"dry_run":true,"imported":0,"conflicts":[]}`,
		`{"node_id":"node-test","policy_revision":3,"dry_run":true,"imported":0,"conflicts":[1]}`,
		`{"node_id":"node-test","policy_revision":3,"dry_run":true,"imported":0,"conflicts":[0,0]}`,
		`{"node_id":"node-test","policy_revision":3,"dry_run":false,"imported":0,"conflicts":[]}`,
		`{"node_id":"node-test","policy_revision":3,"dry_run":true,"imported":1,"conflicts":[]}`,
	} {
		cfg := importAgent(t, func(w http.ResponseWriter, r *http.Request) { reply(w, json.RawMessage(raw)) })
		for _, preview := range []bool{false, true} {
			if _, err := ImportNginx(context.Background(), cfg, []model.Site{{NodeID: cfg.NodeID}}, preview); err == nil {
				t.Fatalf("accepted %s", raw)
			}
		}
	}
}

func TestFleetImportTransport(t *testing.T) {
	agent := importAgent(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/fleet/import-nginx" {
			t.Error("followed redirect")
		}
		http.Redirect(w, r, "/secret", http.StatusTemporaryRedirect)
	})
	sites := []model.Site{{NodeID: agent.NodeID}}
	_, err := ImportNginx(context.Background(), agent, sites, false)
	if err == nil || !strings.Contains(err.Error(), "307") || strings.Contains(err.Error(), "secret") {
		t.Fatal(err)
	}
	agent.HubURL = "http://127.0.0.1"
	if _, err := ImportNginx(context.Background(), agent, sites, false); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Symlink("missing-agent", filepath.Join(dir, agentFile)); err != nil {
		t.Skip(err)
	}
	if _, err := LoadAgentConfig(dir); err == nil {
		t.Fatal("broken credentials treated as standalone")
	}
}
