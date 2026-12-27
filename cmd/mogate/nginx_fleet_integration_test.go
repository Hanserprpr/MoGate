package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"mogate/internal/config"
	"mogate/internal/fleet"
	"mogate/internal/model"
	"mogate/internal/storage"
)

// Run between real TLS registration and the first agent heartbeat. In this
// interval even a successful import must not create a node-local sites table.
func testFleetNginxImport(t *testing.T, hub *storage.Store, dir string, node model.FleetAgentConfig) []model.Site {
	t.Helper()
	fixture := t.TempDir()
	if _, err := adminCertificate(config.Config{DataDir: fixture, AdminAddr: "127.0.0.1:0", AdminTLSSelfSigned: true}); err != nil {
		t.Fatal(err)
	}
	pem := func(name string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(fixture, "admin-tls", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	cert, key := pem("cert.pem"), pem("key.pem")
	path := filepath.Join(fixture, "nginx.conf")
	const raw = `http {
  server {
    listen 127.0.0.1:8443 ssl;
    listen [::1]:8443 ssl;
    server_name localhost;
    ssl_certificate admin-tls/cert.pem;
    ssl_certificate_key admin-tls/key.pem;
    location /api/ { proxy_pass http://127.0.0.1:9001; }
    location / { proxy_pass http://127.0.0.1:9002; }
  }
  server {
    listen 127.0.0.2:8443 ssl;
    server_name localhost;
    ssl_certificate admin-tls/cert.pem;
    ssl_certificate_key admin-tls/key.pem;
    location / { proxy_pass http://127.0.0.1:9003; }
  }
}`
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(success bool, args ...string) string {
		t.Helper()
		cfg, err := config.Parse(append([]string{"-data-dir", dir, "-import-nginx", "-nginx-path", path, "-nginx-certs"}, args...))
		if err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		err = runAdmin(cfg, nil, &out)
		log := out.String() + fmt.Sprint(err)
		if strings.Contains(log, node.NodeToken) || strings.Contains(log, "-----BEGIN") {
			t.Fatal("fleet import exposed credentials or PEM material")
		}
		if (err == nil) != success {
			t.Fatalf("fleet import %v: unexpected result: %s", args, log)
		}
		if _, err := os.Stat(filepath.Join(dir, "mogate.db")); !os.IsNotExist(err) {
			t.Fatal("managed import opened local storage")
		}
		return out.String()
	}
	revision, err := hub.PolicyRevision()
	if err != nil {
		t.Fatal(err)
	}
	badPin := node
	badPin.HubCertPin = strings.Repeat("0", 64)
	if err := fleet.SaveAgentConfig(dir, badPin); err != nil {
		t.Fatal(err)
	}
	run(false)
	if err := fleet.SaveAgentConfig(dir, node); err != nil {
		t.Fatal(err)
	}
	run(false, "-nginx-enable")
	preview := run(true, "-nginx-dry-run")
	if !strings.Contains(preview, "[受管节点] "+node.NodeID) || strings.Count(preview, "[可导入]") != 2 || strings.Count(preview, "TLS/本地证书") != 2 {
		t.Fatal(preview)
	}
	if sites, err := hub.Sites(); err != nil || len(sites) != 0 {
		t.Fatal("failed or preview-only import wrote to Hub", err)
	}
	if rev, err := hub.PolicyRevision(); err != nil || rev != revision {
		t.Fatal("preview changed policy revision", err)
	}
	if saved := run(true); !strings.Contains(saved, "主控已保存 2 个禁用站点") {
		t.Fatal("CLI did not acknowledge managed import")
	}
	if retry := run(true, "-nginx-dry-run", "-nginx-verbose"); strings.Count(retry, "[跳过-冲突]") != 2 {
		t.Fatal(retry)
	}
	sites, err := hub.Sites()
	if err != nil || len(sites) != 2 {
		t.Fatal("expected two Hub sites", err)
	}
	if rev, err := hub.PolicyRevision(); err != nil || rev != revision+1 {
		t.Fatal("expected one Hub policy update", err)
	}
	for _, site := range sites {
		if site.NodeID != node.NodeID || site.Enabled || !site.TLSEnabled || site.AutoTLS || site.ListenPort != 8443 ||
			site.CertPEM != cert || site.KeyPEM != key || !slices.Equal(site.Domains, []string{"localhost"}) {
			t.Fatal("incorrect Hub ownership, TLS material, binding or enabled state")
		}
		if slices.Contains(site.ListenAddresses, "127.0.0.1") {
			if len(site.ListenAddresses) != 2 || !slices.Contains(site.ListenAddresses, "::1") ||
				site.Upstream != "http://127.0.0.1:9002" || len(site.Routes) != 1 ||
				site.Routes[0].Path != "/api/" || len(site.Routes[0].Upstreams) != 1 || site.Routes[0].Upstreams[0].URL != "http://127.0.0.1:9001" {
				t.Fatal("lost multi-address or API path routing")
			}
		} else if !slices.Equal(site.ListenAddresses, []string{"127.0.0.2"}) || site.Upstream != "http://127.0.0.1:9003" {
			t.Fatal("lost separate rehearsal binding")
		}
	}
	return sites
}

// Exercise the same endpoint that populates the Hub's site list. A node can
// upload the key, but even an administrator must not receive it in this list.
func checkFleetNginxList(t *testing.T, client *http.Client, node model.FleetAgentConfig, count int) {
	t.Helper()
	base := node.HubURL + "/api/v1"
	body := strings.NewReader(`{"username":"admin","password":"local-test-password"}`)
	login, err := client.Post(base+"/auth/login", "application/json", body)
	if err != nil {
		t.Fatal(err)
	}
	defer login.Body.Close()
	var session struct{ Data struct{ Token string } }
	if err := json.NewDecoder(login.Body).Decode(&session); err != nil || session.Data.Token == "" {
		t.Fatal("could not start Hub admin session", err)
	}
	req, err := http.NewRequest("GET", base+"/sites", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+session.Data.Token)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var list struct{ Data struct{ Items []model.Site } }
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil || len(list.Data.Items) != count {
		t.Fatal("imported sites missing from Hub list", err)
	}
	for _, site := range list.Data.Items {
		if site.NodeID != node.NodeID || site.Enabled || site.KeyPEM != "" || !site.KeyPEMSet {
			t.Fatal("incorrect Hub list placement, activation or private key redaction")
		}
	}
}

func checkFleetNginxSnapshot(t *testing.T, local *storage.Store, imported []model.Site) {
	t.Helper()
	for _, want := range imported {
		got, err := local.Site(want.ID)
		if err != nil || got.NodeID != "" || got.Enabled || got.CertPEM != want.CertPEM || got.KeyPEM != want.KeyPEM ||
			got.Upstream != want.Upstream || !slices.Equal(got.ListenAddresses, want.ListenAddresses) || !reflect.DeepEqual(got.Routes, want.Routes) {
			t.Fatal("first snapshot lost imported configuration or changed its state", err)
		}
	}
}
