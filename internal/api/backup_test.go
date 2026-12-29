package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"mogate/internal/model"
)

const backupExportPath = "/system/backup/export"
const secretExportBody = `{"include_secrets":true,"password":"` + testAdminPassword + `"}`

func (f *fixture) restore(bundle map[string]any, mode string, status int) map[string]any {
	f.t.Helper()
	body, err := json.Marshal(map[string]any{"backup": bundle, "mode": mode})
	if err != nil {
		f.t.Fatal(err)
	}
	return f.call("POST", "/system/backup/import", string(body), status)
}

func backupSite(data map[string]any) map[string]any {
	return data["sites"].([]any)[0].(map[string]any)
}

func TestBackupReplaceMergeReloadAndAudit(t *testing.T) {
	f := setup(t)
	f.call("PUT", "/system/settings", `{"real_ip_mode":"xff"}`, 200)
	base := f.call("GET", backupExportPath, "", 200)
	if base["version"] != float64(3) || base["redacted"] != true {
		t.Fatal("missing backup metadata")
	}
	if _, err := time.Parse(time.RFC3339, base["exported_at"].(string)); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"sites", "ip_rules", "coraza_groups", "custom_rules", "cc_rules", "geo_rule", "engines", "settings"} {
		if base[k] == nil {
			t.Fatalf("missing %s in backup", k)
		}
	}
	f.call("POST", "/rules/ip", `{"confirm_permanent":true,"site_id":"site-1","list_type":"blacklist","ip_cidr":"192.0.2.5"}`, 200)
	f.call("POST", "/rules/custom", `{"name":"test custom","conditions":[{"field":"uri","operator":"prefix","value":"/restricted"}]}`, 200)
	f.call("POST", "/rules/cc", `{"name":"test cc","path_pattern":"/checkout","window_seconds":45,"max_requests":10}`, 200)
	f.call("PUT", "/rules/geo", `{"enabled":true,"mode":"blacklist","countries":["JP"],"action":"observe"}`, 200)
	blocked := f.call("GET", backupExportPath, "", 200)
	backupSite(blocked)["name"] = "restored"
	blocked["settings"].(map[string]any)["block_page_title"] = "imported block page"
	f.visit("/ordinary", "192.0.2.5", "", nil, 403)

	f.restore(base, "replace", 200)
	f.visit("/ordinary", "192.0.2.5", "", nil, 200)
	for _, kind := range []string{"ip", "custom", "cc"} {
		if len(f.call("GET", "/rules/"+kind, "", 200)["items"].([]any)) != 0 {
			t.Fatalf("did not remove %s rules", kind)
		}
	}
	extra := freePort(t)
	f.call("POST", "/sites", fmt.Sprintf(`{"name":"extra","listen_port":%d,"domains":["extra.local"],"upstream":"%s"}`, extra, f.url), 200)
	f.call("POST", "/rules/ip", `{"confirm_permanent":true,"list_type":"blacklist","ip_cidr":"192.0.2.1"}`, 200)
	for range 2 {
		result := f.restore(blocked, "merge", 200)
		if result["imported_sites"] != float64(1) || result["imported_rules"].(float64) < 3 || result["message"] == "" {
			t.Fatal(result)
		}
		sites, err := f.s.Store.Sites()
		if err != nil || len(sites) != 2 || !slices.Contains(f.s.proxy.Ports(), extra) {
			t.Fatal("merge discarded a site or duplicated it", err)
		}
		site, err := f.s.Store.Site("site-1")
		if err != nil || site.Name != "restored" {
			t.Fatal("merge failed to update by ID", err)
		}
		rules, err := f.s.Store.IPRules()
		if err != nil || len(rules) != 2 {
			t.Fatal(rules, err)
		}
		if f.call("GET", "/rules/geo", "", 200)["enabled"] != true {
			t.Fatal("geo was not restored")
		}
		f.visit("/ordinary", "192.0.2.5", "", nil, 403)
	}
	f.restore(base, "replace", 200)
	if ports := f.s.proxy.Ports(); !slices.Equal(ports, []int{f.port}) {
		t.Fatal("stale listeners", ports)
	}
	f.visit("/ordinary", "192.0.2.5", "", nil, 200)
	if count := f.call("GET", "/system/audit?action=backup.import&q=admin", "", 200)["total"]; count != float64(4) {
		t.Fatal("missing import audit entries", count)
	}
}

func TestBackupRejectsInvalidOrUncommittableChanges(t *testing.T) {
	f := setup(t)
	orig, err := f.s.Store.Site("site-1")
	if err != nil {
		t.Fatal(err)
	}
	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	proposed := func() map[string]any {
		b := f.call("GET", backupExportPath, "", 200)
		backupSite(b)["name"] = "must not be committed"
		b["settings"].(map[string]any)["log_retention_days"] = 13
		b["ip_rules"] = []any{map[string]any{"id": "ip-test", "site_id": "site-1", "ip_cidr": "127.0.0.1", "list_type": "blacklist", "created_at": time.Now().UTC()}}
		return b
	}
	check := func() {
		t.Helper()
		site, err := f.s.Store.Site(orig.ID)
		if err != nil || site.Name != orig.Name || site.ListenPort != orig.ListenPort {
			t.Fatal("site changed after failed import", err)
		}
		settings, err := f.s.Store.Settings()
		if err != nil || settings.LogRetentionDays == 13 {
			t.Fatal("settings changed after failed import", err)
		}
		if rules, err := f.s.Store.IPRules(); err != nil || len(rules) != 0 {
			t.Fatal("rules changed after failed import", err)
		}
		if !slices.Equal(f.s.proxy.Ports(), []int{f.port}) {
			t.Fatal("ports changed after failed import")
		}
		f.probe("/ordinary", 200)
	}
	for name, alter := range map[string]func(map[string]any){
		"version":          func(b map[string]any) { b["version"] = 99 },
		"missing sites":    func(b map[string]any) { delete(b, "sites") },
		"missing settings": func(b map[string]any) { delete(b, "settings") },
		"site":             func(b map[string]any) { backupSite(b)["mode"] = "invalid" },
		"IP":               func(b map[string]any) { b["ip_rules"].([]any)[0].(map[string]any)["ip_cidr"] = "bad" },
		"custom": func(b map[string]any) {
			b["custom_rules"] = []any{map[string]any{"id": "c", "name": "bad", "enabled": true, "action": "unknown"}}
		},
		"CC": func(b map[string]any) {
			b["cc_rules"] = []any{map[string]any{"id": "cc", "name": "bad", "enabled": true, "max_requests": -1}}
		},
		"geo":      func(b map[string]any) { b["geo_rule"].(map[string]any)["mode"] = "bad" },
		"engine":   func(b map[string]any) { b["engines"].(map[string]any)["coraza"].(map[string]any)["paranoia_level"] = 9 },
		"settings": func(b map[string]any) { b["settings"].(map[string]any)["trusted_proxies"] = []string{"bad"} },
		"listener": func(b map[string]any) { backupSite(b)["listen_port"] = busy.Addr().(*net.TCPAddr).Port },
	} {
		t.Log(name)
		b := proposed()
		alter(b)
		f.restore(b, "replace", 400)
		check()
	}
	f.restore(proposed(), "unknown", 400)
	check()
	// Inject a failure inside SQLite after validation and listener preparation.
	db, err := sql.Open("sqlite", filepath.Join(f.s.Store.DataDir(), "mogate.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TRIGGER reject_restore BEFORE INSERT ON ip_rules BEGIN SELECT RAISE(ABORT,'restore rollback test'); END`); err != nil {
		t.Fatal(err)
	}
	b := proposed()
	backupSite(b)["listen_port"] = freePort(t)
	f.restore(b, "replace", 500)
	check()
	if latest := f.call("GET", "/system/audit?action=backup.import&page_size=1", "", 200)["items"].([]any)[0].(map[string]any); latest["status"] != "failed" {
		t.Fatal(latest)
	}
}

func TestBackupSecretRedaction(t *testing.T) {
	f := setup(t)
	const key = "test-only-crowdsec-key"
	f.call("PUT", "/engines/crowdsec", `{"api_key":"`+key+`","enabled":false}`, 200)
	f.call("PUT", "/engines/openappsec", `{"agent_token":"private-agent-token"}`, 200)
	const source = "https://example.org/private-patch"
	if err := f.s.Store.SavePatch(model.VirtualPatch{
		ID: "custom", Name: "custom", SourceURL: source,
		SecLang: `SecRule REQUEST_URI "@contains /backup-test" "id:777001,phase:1,deny,status:403"`,
	}); err != nil {
		t.Fatal(err)
	}
	cert, private := testAlertCertificate(t)
	redisCert, redisKey := testAlertCertificate(t)
	f.call("PUT", "/system/settings", fmt.Sprintf(`{
		"alert_webhook_url":"https://example.org/private-hook","prometheus_token":"private-metrics",
		"cluster":{"redis_addr":"rediss://localhost:6379","redis_password":"private-redis","tls_client_cert":%q,"tls_client_key":%q}}`,
		redisCert, redisKey), 200)
	input, err := json.Marshal(map[string]any{
		"tls_enabled": true,
		"cert_pem":    cert,
		"key_pem":     private,
		"auth_gate":   map[string]any{"username": "guest", "password": "site-secret", "enabled": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, site := range []map[string]any{
		f.call("PUT", "/sites/site-1", string(input), 200),
		f.call("GET", "/sites", "", 200)["items"].([]any)[0].(map[string]any),
	} {
		if site["key_pem"] != "" || site["key_pem_set"] != true {
			t.Fatal("site response did not redact the backup key")
		}
	}
	f.call("GET", backupExportPath+"?include_secrets=true", "", 400)
	redacted := f.call("GET", backupExportPath, "", 200)
	for _, b := range []map[string]any{redacted, f.call("POST", backupExportPath+"?include_secrets=true", `{"include_secrets":false}`, 200)} {
		cluster := b["settings"].(map[string]any)["cluster"].(map[string]any)
		if b["redacted"] != true || cluster["tls_client_key_set"] != true || cluster["tls_client_key"] != nil {
			t.Fatal("expected redacted backup with Redis TLS key indicator")
		}
		dump, _ := json.Marshal(b)
		for _, secret := range []string{key, "BEGIN PRIVATE KEY", "private-hook", "private-metrics", "private-redis", "private-agent-token", source, "password_hash", "site-secret"} {
			if strings.Contains(string(dump), secret) {
				t.Fatal("secret exposed by redacted export")
			}
		}
	}
	full := func() {
		t.Helper()
		b := f.call("POST", backupExportPath, secretExportBody, 200)
		cfg := b["settings"].(map[string]any)
		cluster := cfg["cluster"].(map[string]any)
		engines := b["engines"].(map[string]any)
		if b["redacted"] != false || backupSite(b)["key_pem"] != private ||
			cluster["tls_client_key"] != redisKey || cluster["redis_password"] != "private-redis" ||
			cfg["alert_webhook_url"] != "https://example.org/private-hook" || cfg["prometheus_token"] != "private-metrics" ||
			engines["crowdsec"].(map[string]any)["api_key"] != key || engines["openappsec"].(map[string]any)["agent_token"] != "private-agent-token" ||
			!slices.ContainsFunc(b["patches"].([]any), func(p any) bool { return p.(map[string]any)["source_url"] == source }) {
			t.Fatal("secret export did not round-trip")
		}
		dump, _ := json.Marshal(b)
		if strings.Contains(string(dump), "password_hash") || strings.Contains(string(dump), "site-secret") || b["users"] != nil {
			t.Fatal("full backup exposed login credentials")
		}
	}
	full()
	f.restore(redacted, "replace", 200)
	full()
	cluster := redacted["settings"].(map[string]any)["cluster"].(map[string]any)
	for field, changed := range map[string]string{"redis_addr": "rediss://other:6379", "tls_client_cert": redisCert + "\n"} {
		old := cluster[field]
		cluster[field] = changed
		f.restore(redacted, "merge", 400)
		cluster[field] = old
	}
	cs := redacted["engines"].(map[string]any)["crowdsec"].(map[string]any)
	cs["lapi_url"] = "http://127.0.0.1:60000"
	for _, enabled := range []bool{false, true} {
		cs["enabled"] = enabled
		f.restore(redacted, "merge", 400)
		full()
	}
}

func TestBackupSecondaryAuthenticationAndAudit(t *testing.T) {
	f := setup(t)
	f.call("GET", backupExportPath, "", 200)
	f.call("GET", backupExportPath+"?include_secrets=true", "", 400)
	f.call("POST", backupExportPath, `{"include_secrets":true,"password":"wrong"}`, 401)
	secret := f.call("POST", "/auth/2fa/setup", "", 200)["secret"].(string)
	key, err := totpEncoding.DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	code := func() string { return totp(key, time.Now().Unix()/30) }
	f.call("POST", "/auth/2fa/enable", fmt.Sprintf(`{"secret":%q,"code":%q}`, secret, code()), 200)
	f.call("POST", backupExportPath, secretExportBody, 401)
	withCode := func(value string) string {
		return fmt.Sprintf(`{"include_secrets":true,"password":%q,"totp_code":%q}`, testAdminPassword, value)
	}
	f.call("POST", backupExportPath, withCode("bad"), 401)
	if b := f.call("POST", backupExportPath, withCode(code()), 200); b["redacted"] != false {
		t.Fatal("secondary authentication did not enable secret export")
	}
	for action, want := range map[string][]string{
		"backup.export":         {"failed", "success"},
		"backup.export_secrets": {"success", "failed", "failed", "failed"},
	} {
		logs, err := f.s.Store.AuditLogs(1, 20, action, "")
		if err != nil || len(logs.Items) != len(want) {
			t.Fatalf("%s: got %d entries, want %d, err %v", action, len(logs.Items), len(want), err)
		}
		for i, entry := range logs.Items {
			if entry.Username != "admin" || entry.Action != action || entry.Status != want[i] ||
				strings.Contains(entry.Detail, testAdminPassword) || strings.Contains(entry.Detail, secret) {
				t.Fatalf("unexpected %s audit entry %d", action, i)
			}
		}
	}
}

func TestPageThemeSettingsAndBackup(t *testing.T) {
	f := setup(t)
	const path = "/system/settings"
	check := func(want string) {
		t.Helper()
		got := f.call("GET", path, "", 200)["page_theme"]
		stored, err := f.s.Store.Settings()
		if err != nil || got != want || stored.PageTheme != want {
			t.Fatalf("want %s, GET %v, stored %s, err %v", want, got, stored.PageTheme, err)
		}
	}
	check("safeline")
	if got := f.call("PUT", path, `{"page_theme":"linear","block_page_title":"Test"}`, 200); got["page_theme"] != "linear" || got["block_page_title"] != "Test" {
		t.Fatal(got)
	}
	f.call("PUT", path, `{"block_page_subtitle":"updated"}`, 200)
	for _, bad := range []string{`"unknown"`, `"LINEAR"`, `42`, `""`, `null`} {
		f.call("PUT", path, `{"page_theme":`+bad+`}`, 400)
	}
	check("linear")
	b := f.call("GET", backupExportPath, "", 200)
	settings := b["settings"].(map[string]any)
	if settings["page_theme"] != "linear" {
		t.Fatal("theme missing in backup")
	}
	f.call("PUT", path, `{"page_theme":"safeline"}`, 200)
	check("safeline")
	f.restore(b, "replace", 200)
	check("linear")
	settings["page_theme"] = "unknown"
	f.restore(b, "merge", 400)
	check("linear")
	delete(settings, "page_theme")
	f.restore(b, "replace", 200)
	check("safeline")
}

func TestSemanticBackup(t *testing.T) {
	f := setup(t)
	const path = "/engines/semantic"
	f.call("PUT", path, `{"threshold":84,"mode":"observe"}`, 200)
	b := f.call("GET", backupExportPath, "", 200)
	engines := b["engines"].(map[string]any)
	sem := engines["semantic"].(map[string]any)
	if sem["threshold"] != float64(84) || sem["mode"] != "observe" {
		t.Fatal(sem)
	}
	f.call("PUT", path, `{"threshold":60,"mode":"block"}`, 200)
	f.restore(b, "replace", 200)
	check := func() {
		t.Helper()
		got := f.call("GET", "/engines", "", 200)["semantic"].(map[string]any)["config"].(map[string]any)
		if got["mode"] != "observe" || got["threshold"] != float64(84) {
			t.Fatal(got)
		}
	}
	check()
	sem["threshold"] = 101
	f.restore(b, "merge", 400)
	check()
	delete(engines, "semantic")
	f.restore(b, "replace", 200)
	check()
}
