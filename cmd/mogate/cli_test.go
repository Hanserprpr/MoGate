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
	for _, source := range []string{"random", "env", "stdin"} {
		t.Run(source, func(t *testing.T) {
			t.Setenv("MOGATE_ADMIN_PASSWORD", "")
			dir := t.TempDir()
			args := []string{"-init-only", "-admin-addr", ":9876", "-data-dir", dir}
			const custom = " custom * password "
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
			if source == "random" {
				want = strings.TrimSuffix(out, "\n")
				if len(want) != 16 || len(out) != 17 {
					t.Fatal("expected a single password line")
				}
			} else if out != "" {
				t.Fatal("unexpected output for custom password")
			}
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
			if err != nil || admin.MustChangePassword != (source == "random") || bcrypt.CompareHashAndPassword([]byte(admin.PasswordHash), []byte(want)) != nil {
				t.Fatal("unexpected initialized credentials")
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
		registered.EngineVersion != semantic.Version() || registered.Version != moGateVersion {
		t.Fatal("unexpected registration metadata", err)
	}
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
