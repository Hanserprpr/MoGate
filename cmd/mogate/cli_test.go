package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"mogate/internal/config"
	"mogate/internal/engine/semantic"
	"mogate/internal/fleet"
	"mogate/internal/model"
	"mogate/internal/storage"
)

func TestAdminCommand(t *testing.T) {
	if os.Getenv("MOGATE_CLI_TEST") == "1" {
		os.Args = os.Args[2:] // Skip the test binary and -test.run, leaving -- as argv[0].
		main()
		return
	}

	t.Setenv("MOGATE_ADMIN_PASSWORD", "")
	dir := t.TempDir()
	db, err := storage.Open(dir) // Keep a second process's database open across every update.
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	const password, key, token = "Reset secret 1!", "test-bouncer-key", "test-agent-token"
	checkSecrets := func(s string) {
		t.Helper()
		for _, secret := range []string{password, key, token} {
			if strings.Contains(s, secret) {
				t.Fatal("sensitive field leaked")
			}
		}
	}
	runCLI := func(success bool, stdin string, args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		// Deliberately unusable as a listener. All administration commands must
		// terminate by themselves and never start the control plane.
		flags := []string{"-test.run=^TestAdminCommand$", "--", "-data-dir", dir, "-admin-addr", "invalid"}
		child := exec.CommandContext(ctx, os.Args[0], append(flags, args...)...)
		child.Env = append(os.Environ(), "MOGATE_CLI_TEST=1", "GORACE=atexit_sleep_ms=0")
		child.Stdin = strings.NewReader(stdin)
		output, err := child.CombinedOutput()
		checkSecrets(string(output))
		if ctx.Err() != nil || success != (err == nil) || len(output) == 0 {
			t.Fatalf("expected success=%v, got %v, output %q", success, err, output)
		}
	}

	credPath := filepath.Join(dir, "initial-admin-password")
	if err := os.WriteFile(credPath, []byte(db.InitialPassword+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	runCLI(false, "", "-reset-password", "short")
	runCLI(false, "", "-reset-password", "仅三个")
	runCLI(false, "", "-reset-password", strings.Repeat("x", 73))
	if raw, err := os.ReadFile(credPath); err != nil || string(raw) != db.InitialPassword+"\n" {
		t.Fatal("failed reset changed the initial password file", err)
	}
	runCLI(true, "", "-reset-password", password)
	if _, err := os.Lstat(credPath); !os.IsNotExist(err) {
		t.Fatal("successful reset did not remove the initial password file", err)
	}
	u, err := db.User("admin")
	if err != nil || u.MustChangePassword || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)) != nil {
		t.Fatal("password did not persist")
	}
	runCLI(true, password+"\n", "-reset-password-stdin")
	u, err = db.User("admin")
	if err != nil {
		t.Fatal(err)
	}
	if err = db.SetTOTP(u, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"); err != nil {
		t.Fatal(err)
	}
	runCLI(false, "", "-disable-2fa", "-reset-password", password)
	runCLI(true, "", "-disable-2fa")
	u, err = db.User("admin")
	if err != nil || u.TOTPEnabled || u.TOTPSecret != "" {
		t.Fatal("local recovery failed")
	}
	recovery, err := db.AuditLogs(1, 20, "auth.2fa.disable", "")
	if err != nil || recovery.Total != 1 || recovery.Items[0].ClientIP != "local" {
		t.Fatal("missing recovery audit")
	}

	runCLI(true, "", "-configure-crowdsec", "-cs-enable=true", "-cs-lapi-url", "http://127.0.0.1:8123",
		"-cs-api-key", key, "-cs-feedback=true", "-cs-log-path", dir+"/feedback")
	runCLI(false, "", "-configure-crowdsec", "-cs-lapi-url", "http://localhost:4000")
	var cs model.CrowdSecConfig
	if err := db.Engine("crowdsec", &cs); err != nil || !cs.Enabled || !cs.LogFeedbackEnabled ||
		cs.LAPIURL != "http://127.0.0.1:8123" || cs.APIKey != key || cs.LogFilePath != dir+"/feedback" || cs.PollIntervalSec != 10 {
		t.Fatal("incorrect CrowdSec update")
	}
	runCLI(true, key+"\n", "-configure-crowdsec", "-cs-api-key-stdin", "-cs-enable=false", "-cs-feedback=false")
	if err := db.Engine("crowdsec", &cs); err != nil || cs.Enabled || cs.LogFeedbackEnabled || cs.APIKey != key || cs.LogFilePath != dir+"/feedback" {
		t.Fatal("incorrect CrowdSec partial update")
	}

	runCLI(true, "", "-configure-openappsec", "-oa-enable=true", "-oa-mode=prevent", "-oa-token", token, "-oa-log-path", dir+"/ml*")
	runCLI(true, "", "-configure-openappsec", "-oa-token=")
	runCLI(false, "", "-configure-openappsec", "-oa-mode=invalid", "-oa-clear-token")
	var oa model.OpenAppSecConfig
	if err := db.Engine("openappsec", &oa); err != nil || !oa.Enabled || oa.Mode != "prevent" || oa.AgentToken != token ||
		!oa.TokenConfigured || oa.ModelTier != "advanced" || oa.LogIngestPath != dir+"/ml*" || oa.ConfidenceThreshold != 0.75 {
		t.Fatal("incorrect open-appsec update")
	}
	runCLI(true, "", "-configure-openappsec", "-oa-clear-token", "-oa-enable=false")
	if err := db.Engine("openappsec", &oa); err != nil || oa.Enabled || oa.AgentToken != "" || oa.TokenConfigured || oa.ModelTier != "basic" {
		t.Fatal("incorrect open-appsec clear")
	}
	runCLI(true, token+"\n", "-configure-openappsec", "-oa-token-stdin")
	if err := db.Engine("openappsec", &oa); err != nil || oa.AgentToken != token {
		t.Fatal("stdin token not saved")
	}

	audit, err := db.AuditLogs(1, 20, "", "")
	if err != nil || audit.Total != 9 {
		t.Fatal(audit.Total, err)
	}
	raw, err := json.Marshal(audit.Items)
	if err != nil {
		t.Fatal(err)
	}
	checkSecrets(string(raw))
	passwordAudit, err := db.AuditLogs(1, 20, "auth.password", "")
	if err != nil || passwordAudit.Total != 2 || passwordAudit.Items[0].Target != "admin" || passwordAudit.Items[0].Status != "success" {
		t.Fatal("missing password audit")
	}
}

func TestInitOnly(t *testing.T) {
	for _, source := range []string{"random", "env", "stdin", "node"} {
		t.Run(source, func(t *testing.T) {
			t.Setenv("MOGATE_ADMIN_PASSWORD", "")
			dir := t.TempDir()
			args := []string{"-init-only", "-admin-addr", ":9876", "-data-dir", dir}
			const custom = " custom * password "
			if source == "node" {
				args = append(args, "-no-demo-site")
			}
			if source == "env" {
				t.Setenv("MOGATE_ADMIN_PASSWORD", custom)
			}
			if source == "stdin" {
				args = append(args, "-init-password-stdin")
			}
			cfg, err := config.Parse(args)
			if err != nil || cfg.Command.Name != "init-only" {
				t.Fatal("init command not selected", err)
			}
			initDB := func() string {
				t.Helper()
				var out strings.Builder
				if err := runAdmin(cfg, strings.NewReader(custom+"\n"), &out); err != nil {
					t.Fatal(err)
				}
				return out.String()
			}
			out := initDB()
			want := custom
			if source == "random" || source == "node" {
				want = strings.TrimSuffix(out, "\n")
				if len(want) != 16 || len(out) != 17 {
					t.Fatal("expected a single password line")
				}
			} else if out != "" {
				t.Fatal("unexpected output for custom password")
			}
			// Re-running init with the opposite choice must not add or remove sites.
			cfg.Command.NoDemoSite = !cfg.Command.NoDemoSite
			if initDB() != "" {
				t.Fatal("repeated init printed a password")
			}
			if _, err := os.Lstat(filepath.Join(dir, "initial-admin-password")); !os.IsNotExist(err) {
				t.Fatal("init-only should not create a credential file", err)
			}
			db, err := storage.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			admin, err := db.User("admin")
			if err != nil || admin.MustChangePassword != (source == "random" || source == "node") || bcrypt.CompareHashAndPassword([]byte(admin.PasswordHash), []byte(want)) != nil {
				t.Fatal("unexpected initialized credentials")
			}
			if source == "node" {
				if sites, err := db.Sites(); err != nil || len(sites) != 0 {
					t.Fatal("fresh node should not listen on any proxy port", err)
				}
				if settings, err := db.Settings(); err != nil || settings.LogRetentionDays != 30 {
					t.Fatal("missing default settings", err)
				}
				return
			}
			site, err := db.Site("site-1")
			if err != nil || site.Upstream != "http://127.0.0.1:9876/internal/echo" {
				t.Fatal("wrong demo upstream", err)
			}
		})
	}
}

// Exercise the real TLS endpoint, CLI, daemon workers and SQLite policy publication.
func TestFleetCLIAndDaemon(t *testing.T) {
	t.Setenv("MOGATE_ADMIN_PASSWORD", "local-test-password")
	hubCfg := config.Config{DataDir: t.TempDir(), AdminAddr: freeAddr(t).String(), AdminTLSSelfSigned: true, ProxyLoopback: true}
	nodeCfg := config.Config{DataDir: t.TempDir(), AdminAddr: "127.0.0.1:0", ProxyLoopback: true}

	prepare := func(dir string) *storage.Store {
		t.Helper()
		db, err := storage.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := db.Close(); err != nil {
				t.Error(err)
			}
		})
		if err := db.DeleteSite("site-1"); err != nil {
			t.Fatal(err)
		}
		return db
	}
	start := func(cfg config.Config) {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- run(ctx, cfg) }()
		t.Cleanup(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(12 * time.Second):
				t.Error("daemon shutdown timed out")
			}
		})
	}
	db := prepare(hubCfg.DataDir)
	settings, err := db.Settings()
	if err != nil {
		t.Fatal(err)
	}
	settings.BlockPageTitle = "Fleet integration test"
	if err := db.SaveSettings(settings); err != nil {
		t.Fatal(err)
	}
	const token = "one-time-registration-token"
	if err := db.CreateFleetJoinToken(model.FleetJoinToken{
		ID: "test-token", TokenHash: fmt.Sprintf("%x", sha256.Sum256([]byte(token))), ExpiresAt: time.Now().Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	cert, err := adminCertificate(hubCfg)
	if err != nil {
		t.Fatal(err)
	}
	pin := certSHA256(cert.Certificate[0])
	if pin != fmt.Sprintf("%x", sha256.Sum256(cert.Certificate[0])) {
		t.Fatal("wrong Hub certificate fingerprint")
	}
	hubURL := "https://" + hubCfg.AdminAddr
	client, err := fleet.NewHTTPClient(hubURL, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	start(hubCfg)
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(30 * time.Millisecond) {
		resp, err := client.Get(hubURL + "/api/v1/health")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("Hub not ready", err)
		}
	}
	join, err := config.Parse([]string{"-data-dir", nodeCfg.DataDir, "-fleet-join", "-fleet-hub", hubURL,
		"-fleet-pin", pin, "-fleet-name", "Edge 1", "-fleet-group", "east", "-fleet-token-stdin"})
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := runAdmin(join, strings.NewReader(""), &out); err == nil {
		t.Fatal("accepted missing stdin")
	}
	if err := runAdmin(join, strings.NewReader(token+"\nignored\n"), &out); err != nil {
		t.Fatal(err)
	}
	node, err := fleet.LoadAgentConfig(nodeCfg.DataDir)
	if err != nil || node == nil {
		t.Fatal("missing credentials", err)
	}
	if out.String() != fmt.Sprintf("已接入主控 %s | 节点 Edge 1 (%s)\n", hubURL, node.NodeID) ||
		strings.Contains(out.String(), node.NodeToken) || strings.Contains(out.String(), token) {
		t.Fatal("unexpected join output or leaked secret")
	}
	if _, err := os.Stat(filepath.Join(nodeCfg.DataDir, "mogate.db")); !os.IsNotExist(err) {
		t.Fatal("join initialized SQLite")
	}
	registered, err := db.FleetNode(node.NodeID)
	if err != nil || registered.Group != "east" || registered.OSArch != runtime.GOOS+"/"+runtime.GOARCH ||
		registered.EngineVersion != semantic.Version() || registered.Version != model.Version {
		t.Fatal("unexpected registration metadata", err)
	}
	imported := testFleetNginxImport(t, db, nodeCfg.DataDir, *node)
	checkFleetNginxList(t, client, *node, len(imported))
	local := prepare(nodeCfg.DataDir)
	start(nodeCfg)
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(30 * time.Millisecond) {
		got, err := local.Settings()
		if err != nil {
			t.Fatal(err)
		}
		if got.BlockPageTitle == settings.BlockPageTitle {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("initial Hub policy was not persisted")
		}
	}
	checkFleetNginxSnapshot(t, local, imported)
	leave, err := config.Parse([]string{"-data-dir", nodeCfg.DataDir, "-fleet-leave"})
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runAdmin(leave, nil, &out); err != nil || out.String() != "已退出主控纳管，重启服务后将恢复单机模式\n" {
		t.Fatal("unexpected leave result", err)
	}
	if node, err := fleet.LoadAgentConfig(nodeCfg.DataDir); err != nil || node != nil {
		t.Fatal("credentials not removed", err)
	}
}

func TestNginxStreamSummary(t *testing.T) {
	stream := model.Site{Stream: &model.StreamConfig{Protocol: "tcp"}}
	var out strings.Builder
	printImportSummary(&out, []model.Site{stream}, true, "protect")
	if strings.Contains(out.String(), "防护模式") || !strings.Contains(out.String(), "四层透传") {
		t.Fatal(out.String())
	}
	out.Reset()
	printImportSummary(&out, []model.Site{stream, {}}, false, "protect")
	for _, want := range []string{"默认禁用", "1 个 HTTP 站点使用防护模式", "1 个 TCP/UDP 站点使用四层透传"} {
		if !strings.Contains(out.String(), want) {
			t.Fatal(out.String())
		}
	}
}

func TestNginxPreviewSummary(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nginx.conf")
	raw := `http {
  sendfile on;
  access_log /tmp/access.log;
  server { listen 192.0.2.1:443 ssl; server_name one.test; location / { proxy_pass http://app; } }
  server { listen 192.0.2.2:443 ssl; server_name one.test; location / { proxy_pass http://app; } }
}
stream {
  server { listen 7000; }
}`
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse([]string{"-data-dir", filepath.Join(dir, "data"), "-import-nginx", "-nginx-path", path, "-nginx-dry-run"})
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := runAdmin(cfg, strings.NewReader(""), &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"发现 3 个站点", "可导入 2", "不支持 1", "2 个站点未导入本地证书", "连接与传输", "日志", path + ":8 stream · server", "缺少四层 proxy_pass"} {
		if strings.Count(out.String(), want) != 1 {
			t.Errorf("expected %q once in %s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "http 块") || strings.Contains(out.String(), "proxy_pass http://app") {
		t.Fatal(out.String())
	}
}

func TestCLIImportNginx(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "db")
	if _, err := adminCertificate(config.Config{AdminTLSSelfSigned: true, DataDir: dir, AdminAddr: "localhost:9443"}); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	a := write("a.conf", fmt.Sprintf(`
        upstream backend { server 127.0.0.1:8081; server 127.0.0.1:8082; }
        server { listen 80; server_name localhost; return 301 https://$host$request_uri; }
        server { listen 443 ssl; server_name localhost;
            ssl_certificate "%s/admin-tls/cert.pem"; ssl_certificate_key "%s/admin-tls/key.pem";
            location / { proxy_pass http://backend; } }
        server { listen 81; server_name static.test; root /var/www;
            location / { try_files $uri $uri/ /index.html; }
            location /assets/ { alias /var/assets/; expires 1h; }
            location /api/ { proxy_pass http://backend/v1/; }
        }
        server { listen 83; server_name php.test; location / { fastcgi_pass localhost:9000; } }`, dir, dir))
	b := write("b.conf", `
        server { listen 80; server_name app.test; location / { proxy_pass http://127.0.0.1:9001; } }
        server { listen 80; server_name APP.test; location / { proxy_pass http://127.0.0.1:9002; } }
        server { listen 82; server_name app.test; location / { proxy_pass http://127.0.0.1:9003; } }`)
	run := func(extra ...string) string {
		t.Helper()
		cfg, err := config.Parse(append([]string{"-data-dir", data, "-import-nginx", "-nginx-path", a + ", " + b + ", " + dir + "/missing*.conf"}, extra...))
		if err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		if err := runAdmin(cfg, strings.NewReader(""), &out); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), "-----BEGIN") {
			t.Fatal("PEM leaked")
		}
		return out.String()
	}
	brief := run("-nginx-dry-run", "-nginx-certs")
	for _, want := range []string{"可导入 4", "冲突 1", "不支持 1", "TLS/本地证书", "HTTPS 重定向", "未匹配", "--verbose", "未写入任何站点"} {
		if !strings.Contains(brief, want) {
			t.Errorf("missing %q in %s", want, brief)
		}
	}
	for _, detail := range []string{"[已转换]", "root /var/www", "127.0.0.1:8081", "未导入本地证书"} {
		if strings.Contains(brief, detail) {
			t.Errorf("unexpected %q in %s", detail, brief)
		}
	}
	preview := run("-nginx-dry-run", "-nginx-certs", "-nginx-verbose")
	for _, want := range []string{"已扫描 2", a, b, "未匹配", "root /var/www", "SPA 回退", "alias /var/assets", "缓存 3600 秒", "替换前缀 http://127.0.0.1:8081/v1/", "[可导入]", "[跳过-不支持]", "[跳过-冲突]", "TLS/本地证书", "HTTPS 重定向", "127.0.0.1:8081", "127.0.0.1:8082", "未写入任何站点"} {
		if !strings.Contains(preview, want) {
			t.Errorf("missing %q in %s", want, preview)
		}
	}
	if _, err := os.Stat(data); !os.IsNotExist(err) {
		t.Fatal("preview initialized database", err)
	}
	db, err := storage.Open(data)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	read := func() []model.Site {
		t.Helper()
		sites, err := db.Sites()
		if err != nil {
			t.Fatal(err)
		}
		return sites
	}
	before := len(read())
	if out := run("-nginx-certs"); !strings.Contains(out, "已成功导入 4 个站点（默认状态：禁用/观察模式）") {
		t.Fatal(out)
	}
	sites := read()
	if len(sites) != before+4 {
		t.Fatal(len(sites))
	}
	for _, s := range sites[before:] {
		if s.Enabled || s.Mode != "observe" || !strings.HasPrefix(s.ID, "site-") {
			t.Fatal(s.ID, s.Mode, s.Enabled)
		}
		if s.ListenPort == 81 && (len(s.Routes) != 3 || !s.Routes[0].SPA || !s.Routes[1].Alias || len(s.Routes[2].Upstreams) != 2 || !s.Routes[2].StripPrefix) {
			t.Fatal("incomplete mixed site", s.Routes)
		}
		if s.ListenPort == 443 && (s.KeyPEM == "" || s.CertPEM == "" || !s.ForceHTTPS || s.AutoTLS || len(s.Upstreams) != 2) {
			t.Fatal("TLS import incomplete")
		}
	}
	if out := run("-nginx-dry-run", "-nginx-node", "local"); strings.Count(out, "[跳过-冲突]") != 5 || !strings.Contains(out, "自动证书") {
		t.Fatal(out)
	}
	if out := run(); !strings.Contains(out, "未找到可导入的新站点") || len(read()) != before+4 {
		t.Fatal(out)
	}
	if out := run("-nginx-node", "east", "-nginx-mode", "protect", "-nginx-enable"); !strings.Contains(out, "已成功导入 4 个站点") {
		t.Fatal(out)
	}
	for _, s := range read()[before+4:] {
		if s.NodeID != "east" || !s.Enabled || s.Mode != "protect" {
			t.Fatal(s.ID, s.NodeID, s.Enabled, s.Mode)
		}
	}
	if out := run("-nginx-node", "*", "-nginx-dry-run"); strings.Contains(out, "[可导入]") {
		t.Fatal(out)
	}
}

func TestCLIReviewableNginxDrafts(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gateway.conf")
	raw := `http {
  include missing-defaults.conf;
  log_format compact '$uri rid=$upstream_http_x_request_id';
  server {
   listen 192.0.2.1:8443 ssl; listen [2001:db8::1]:8443 ssl;
   server_name portal.test;
   set_real_ip_from 192.0.2.9; real_ip_header X-Forwarded-For;
   access_log /var/log/nginx/app.log compact;
   proxy_set_header Forwarded "";
   error_page 502 504 =503 @down;
   location @down {default_type application/json; return 503 '{"error":"down"}';}
   location /assets/ {access_log off; proxy_pass http://static;}
   location / {proxy_pass http://app;}
  }
  server {
   listen 192.0.2.2:8443 ssl; server_name portal.test;
   set $target "/";
   if ($uri = /old) { set $target "/new"; }
   if ($request_method = GET) { return 308 "https://new.example$target"; }
   location / {return 404;}
  }
  server {listen 192.0.2.3:8443 ssl; server_name portal.test; deny all; proxy_pass http://private;}
 }`
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	flags := []string{"-import-nginx", "-nginx-path", path, "-data-dir", filepath.Join(dir, "db")}
	if _, err := config.Parse(append(flags, "-nginx-enable", "-nginx-drafts")); err == nil {
		t.Fatal("enabled drafts accepted")
	}
	run := func(args ...string) string {
		t.Helper()
		cfg, err := config.Parse(append(flags, args...))
		if err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		if err := runAdmin(cfg, strings.NewReader(""), &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	preview := run("-nginx-dry-run")
	if strings.Count(preview, path+":5") != 1 {
		t.Fatal("same-line listen directives should have one source reference", preview)
	}
	if strings.Count(preview, "[跳过-需核对]") != 2 || strings.Contains(preview, "[可导入]") {
		t.Fatal(preview)
	}
	for _, want := range []string{"待核对 2", "不支持 1", "192.0.2.1, 2001:db8::1", "192.0.2.2", "3 个站点未导入本地证书", path + ":2 http · include", "server · deny"} {
		if strings.Count(preview, want) != 1 {
			t.Errorf("expected %q once in %s", want, preview)
		}
	}
	if strings.Contains(preview, "[已转换]") || strings.Count(preview, "未展开的 include") != 1 {
		t.Fatal(preview)
	}
	detail := run("-nginx-dry-run", "-nginx-verbose")
	if strings.Count(detail, "[跳过-需核对]") != 2 || !strings.Contains(detail, "[已转换]") || !strings.Contains(detail, "真实 IP 请求头") || !strings.Contains(detail, "命名 @down") {
		t.Fatal(detail)
	}
	if out := run("-nginx-drafts"); strings.Count(out, "[禁用草稿]") != 2 || !strings.Contains(out, "[跳过-不支持]") || !strings.Contains(out, "已成功导入 2 个站点") {
		t.Fatal(out)
	}
	if out := run("-nginx-drafts", "-nginx-dry-run"); strings.Count(out, "[跳过-冲突]") != 2 {
		t.Fatal(out)
	}
	db, err := storage.Open(filepath.Join(dir, "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	sites, err := db.Sites()
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, site := range sites {
		if site.Name != "portal.test" {
			continue
		}
		count++
		if site.Enabled || len(site.ImportReview) == 0 || len(site.ListenAddresses) == 0 || site.Web == nil {
			t.Fatal(site)
		}
		if len(site.ListenAddresses) == 2 && (site.Web.RealIP == nil || !site.Web.AccessLog.LimitClientFields || len(site.Web.ErrorPages) != 2) {
			t.Fatal(site.Web)
		}
	}
	if count != 2 {
		t.Fatal(count)
	}
}
