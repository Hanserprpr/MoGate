package api

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mogate/internal/model"
	"mogate/internal/nginximport"
)

const nginxApplyPath = "/sites/import/nginx/apply"

func TestNginxImportPreviewRoles(t *testing.T) {
	f := setup(t)
	for _, role := range []string{"operator", "auditor"} {
		f.call("POST", "/system/users", fmt.Sprintf(`{"username":"%s","role":"%s","password":"sample-pass"}`, role, role), 200)
	}
	for _, invalid := range []string{`{"config":" "}`, `{"config":"server {"}`, `{"config":"server {}","default_mode":"bad"}`, `{"config":"server {}"}` + strings.Repeat(" ", 1<<20)} {
		f.call("POST", nginxPreviewPath, invalid, 400)
	}
	before, err := f.s.Store.PolicyRevision()
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range []string{"local", "edge", "*"} {
		body := fmt.Sprintf(`{"config":"include /ignored; server {listen %d;server_name DEMO.LOCAL;proxy_pass http://localhost:9000;}","node_id":%q,"default_mode":"maintenance"}`, f.port, node)
		data := f.call("POST", nginxPreviewPath, body, 200)
		c := data["candidates"].([]any)[0].(map[string]any)
		if (c["conflicts"] != nil) != (node != "edge") || c["site"].(map[string]any)["mode"] != "maintenance" || data["warnings"] == nil {
			t.Fatal(c)
		}
	}
	if after, err := f.s.Store.PolicyRevision(); err != nil || after != before {
		t.Fatal("preview changed policy", err)
	}
	for _, role := range []string{"auditor", "operator"} {
		f.token = f.call("POST", "/auth/login", fmt.Sprintf(`{"username":"%s","password":"sample-pass"}`, role), 200)["token"].(string)
		if role == "auditor" {
			f.call("POST", nginxPreviewPath, "{}", 403)
			f.call("POST", nginxApplyPath, "{}", 403)
			continue
		}
		plan := f.call("POST", nginxPreviewPath, `{"config":"server {server_name app.test;proxy_pass http://127.0.0.1;}"}`, 200)
		candidate := plan["candidates"].([]any)[0].(map[string]any)
		if !strings.Contains(fmt.Sprint(candidate["warnings"]), "运维员") {
			t.Fatal(candidate)
		}
		f.call("POST", nginxApplyPath, `{"sites":[{"upstream":"http://127.0.0.1","upstreams":[{"url":"https://example.org"}]}]}`, 403)
		f.call("POST", nginxApplyPath, `{"sites":[{"name":"external","domains":["app.test"],"listen_port":8088,"upstream":"https://example.org"}]}`, 200)
	}
}

func TestNginxImportBatch(t *testing.T) {
	f := setup(t)
	batch := func(sites ...model.Site) string {
		data, err := json.Marshal(map[string]any{"sites": sites})
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	sites, err := f.s.Store.Sites()
	if err != nil {
		t.Fatal(err)
	}
	a := model.Site{ID: "site-1", Name: "new", Domains: []string{"new.test"}, Upstream: "http://127.0.0.1:9090", ListenPort: freePort(t)}
	f.call("POST", nginxApplyPath, batch(), 400)
	f.call("POST", nginxApplyPath, batch(make([]model.Site, 101)...), 400)
	f.call("POST", nginxApplyPath, batch(a)+strings.Repeat(" ", 2<<20), 400)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for _, modify := range []func(*model.Site){
		func(s *model.Site) { s.ListenPort = 70000 },
		func(s *model.Site) { s.NodeID = "missing" },
		func(s *model.Site) { s.HTTPSPort = -1 },
		func(s *model.Site) { s.DLP.Action = "bad" },
		func(s *model.Site) { s.Enabled = true; s.ListenPort = listener.Addr().(*net.TCPAddr).Port },
	} {
		b := a
		modify(&b)
		f.call("POST", nginxApplyPath, batch(a, b), 400)
		if after, err := f.s.Store.Sites(); err != nil || len(after) != len(sites) {
			t.Fatal("partial write", err)
		}
	}
	b := a
	b.Domains = []string{"secure.test"}
	b.TLSEnabled = true
	b.CertPEM, b.KeyPEM = testAlertCertificate(t)
	a.Enabled = true
	before, _ := f.s.Store.PolicyRevision()
	data := f.call("POST", nginxApplyPath, batch(a, b), 200)
	after, err := f.s.Store.PolicyRevision()
	if err != nil || after != before+1 || data["imported"] != float64(2) {
		t.Fatal("missing policy update", err)
	}
	items := data["items"].([]any)
	first, second := items[0].(map[string]any), items[1].(map[string]any)
	if first["id"] == second["id"] || first["id"] == "site-1" || second["id"] == "site-1" || second["key_pem"] != nil || second["key_pem_set"] != true {
		t.Fatal("ID collision or secret exposure")
	}
	saved, err := f.s.Store.Site(second["id"].(string))
	if err != nil || saved.KeyPEM != b.KeyPEM {
		t.Fatal("private key not stored")
	}
	page, err := f.s.Store.AuditLogs(1, 10, "sites.import.nginx", "")
	if err != nil || page.Total != 1 || !strings.Contains(page.Items[0].Detail, "count=2 domains=new.test,secure.test") {
		t.Fatal(page, err)
	}
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", a.ListenPort))
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestNginxScanLocal(t *testing.T) {
	f := setup(t)
	dir := t.TempDir()
	conf := filepath.Join(dir, "site.conf")
	const sample = `
server {
	listen 443 ssl;
	server_name local.example.com;
	ssl_certificate /etc/letsencrypt/live/local.example.com/fullchain.pem;
	ssl_certificate_key /etc/letsencrypt/live/local.example.com/privkey.pem;
	location / {
		proxy_pass http://127.0.0.1:3000;
	}
}
`
	if err := os.WriteFile(conf, []byte(sample), 0644); err != nil {
		t.Fatal(err)
	}
	prev := localNginxPaths
	localNginxPaths = func() []string { return []string{conf} }
	defer func() { localNginxPaths = prev }()

	raw := f.call("POST", nginxScanLocalPath, `{"default_mode":"observe","default_enabled":false}`, 200)
	var plan nginximport.ImportPlan
	body, _ := json.Marshal(raw)
	if err := json.Unmarshal(body, &plan); err != nil {
		t.Fatal(err)
	}
	if len(plan.ScannedFiles) != 1 || len(plan.Candidates) != 1 {
		t.Fatalf("unexpected scan plan: %+v", plan)
	}
	got := plan.Candidates[0]
	if !got.Recommended || got.CertImported || got.Site.KeyPEM != "" || !got.Site.TLSEnabled || !got.Site.AutoTLS || got.Site.Upstream != "http://127.0.0.1:3000" {
		t.Fatalf("unexpected candidate: %+v", got)
	}

	for _, role := range []string{"operator", "auditor"} {
		f.call("POST", "/system/users", fmt.Sprintf(`{"username":%q,"role":%q,"password":"test-password"}`, role, role), 200)
	}
	for _, role := range []string{"operator", "auditor"} {
		f.token = f.call("POST", "/auth/login", fmt.Sprintf(`{"username":%q,"password":"test-password"}`, role), 200)["token"].(string)
		f.call("POST", nginxScanLocalPath, `{}`, 403)
	}
}

func TestNginxReviewDraft(t *testing.T) {
	f := setup(t)
	config := fmt.Sprintf("server {listen %d; server_name review.test; custom_module missing; proxy_pass http://localhost:9000;}", freePort(t))
	plan := f.call("POST", nginxPreviewPath, fmt.Sprintf(`{"config":%q,"default_enabled":true}`, config), 200)
	candidate := plan["candidates"].([]any)[0].(map[string]any)
	site := candidate["site"].(map[string]any)
	if site["enabled"] != false || !strings.Contains(fmt.Sprint(site["import_review"]), "custom_module") {
		t.Fatal(candidate)
	}
	batch := func(enabled bool) string {
		site["enabled"] = enabled
		b, _ := json.Marshal(map[string]any{"sites": []any{site}})
		return string(b)
	}
	f.call("POST", nginxApplyPath, batch(true), 400)
	saved := f.call("POST", nginxApplyPath, batch(false), 200)["items"].([]any)[0].(map[string]any)
	f.call("POST", nginxApplyPath, batch(false), 400)
	path := "/sites/" + saved["id"].(string)
	f.call("PUT", path, `{"enabled":true}`, 400)
	f.call("PUT", path, `{"import_review":[],"enabled":true}`, 200)
}
