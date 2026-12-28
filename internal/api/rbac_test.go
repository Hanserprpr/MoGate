package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestUsersAndRoleBoundaries(t *testing.T) {
	f := setup(t)
	admin := f.token
	const users = "/system/users"
	f.call("DELETE", users+"/admin", "", 400)
	f.call("PUT", users+"/admin", `{"role":"operator"}`, 400)
	f.call("POST", users, `{"username":"other","password":"sample-pass","role":"owner"}`, 400)
	for _, role := range []string{"operator", "auditor"} {
		f.call("POST", users, fmt.Sprintf(`{"username":"%s","password":"sample-pass","role":"%s"}`, role, role), 200)
	}
	result := f.call("GET", users, "", 200)
	rows := result["items"].([]any)
	raw, _ := json.Marshal(rows)
	if len(rows) != 3 || strings.Contains(string(raw), "password") || strings.Contains(string(raw), "secret") {
		t.Fatal("unexpected public account fields")
	}
	for _, r := range rows {
		u := r.(map[string]any)
		if _, err := time.Parse(time.RFC3339, u["created_at"].(string)); err != nil || u["totp_enabled"] != false {
			t.Fatal(u)
		}
	}
	login := func(name string) string {
		return f.call("POST", "/auth/login", fmt.Sprintf(`{"username":"%s","password":"sample-pass"}`, name), 200)["token"].(string)
	}
	for _, role := range []string{"operator", "auditor"} {
		f.token = login(role)
		f.call("POST", "/events/stream/ticket", "", 200)
		f.call("POST", backupExportPath, "{}", 403)
		f.call("POST", "/auth/logout", "", 200)
		f.call("GET", "/auth/me", "", 401)
	}
	f.token = login("operator")
	f.call("GET", "/sites", "", 200)
	f.call("GET", users, "", 403)
	f.call("GET", "/system/settings", "", 403)
	f.call("GET", backupExportPath, "", 403)
	f.call("PUT", "/system/settings", "{}", 403)
	f.call("PUT", users+"/operator", `{"role":"admin"}`, 403)
	for _, path := range []string{"/engines/crowdsec", "/engines/openappsec", "/engines/semantic", "/rules/coraza/settings"} {
		f.call("PUT", path, "{}", 403)
	}
	f.call("POST", "/engines/openappsec/ingest", "{}", 403)
	f.call("DELETE", "/engines/crowdsec/decisions/123", "", 403)
	f.call("GET", "/engines", "", 200)
	f.call("POST", "/engines/test", `{"site_id":"site-1","vectors":["sqli"]}`, 200)
	f.call("PATCH", "/sites/site-1/mode", `{"mode":"observe"}`, 200)
	f.call("POST", "/rules/ip", `{"list_type":"blacklist","ip_cidr":"192.0.2.17"}`, 403)
	f.call("POST", "/rules/ip", `{"list_type":"blacklist","ip_cidr":"192.0.2.17","duration_seconds":300}`, 200)
	f.call("POST", "/rules/smart-bans/confirm", "{}", 403)
	f.call("POST", "/events/test/ban-ip", `{"duration_seconds":0}`, 403)
	f.call("PUT", "/sites/site-1", `{"smart_ban":true}`, 403)
	op := f.token
	f.token = login("auditor")
	f.call("GET", "/events", "", 200)
	f.call("GET", "/system/settings", "", 200)
	f.call("GET", users, "", 403)
	f.call("POST", "/rules/ip", "{}", 403)
	f.call("PATCH", "/sites/site-1/mode", `{"mode":"protect"}`, 403)
	f.call("POST", "/engines/test", "{}", 403)
	f.call("POST", "/auth/2fa/setup", "{}", 200)
	f.call("PUT", "/auth/password", `{"old_password":"sample-pass","new_password":"auditor-new"}`, 200)
	f.call("GET", "/auth/me", "", 401)
	f.token = admin
	f.call("PUT", users+"/operator", `{"role":"auditor"}`, 200)
	f.token = op
	f.call("POST", "/rules/ip", "{}", 401)
	f.token = login("operator")
	op = f.token
	f.call("POST", "/rules/ip", "{}", 403)
	f.token = admin
	f.call("PUT", users+"/operator", `{"password":"updated-pass"}`, 200)
	f.token = op
	f.call("GET", "/auth/me", "", 401)
	f.token = admin
	f.call("DELETE", users+"/auditor", "", 200)
	f.call("PUT", users+"/operator", `{"role":"admin"}`, 200)
	f.call("PUT", users+"/admin", `{"role":"auditor"}`, 200)
	f.call("GET", users, "", 401)
	f.token = f.call("POST", "/auth/login", testLogin, 200)["token"].(string)
	f.call("GET", users, "", 403)
}

func TestClusterSettingsAndRedaction(t *testing.T) {
	f := setup(t)
	if f.s.cluster.Load() != nil || f.call("GET", "/system/cluster/status", "", 200)["enabled"] != false {
		t.Fatal("cluster enabled by default")
	}
	v := f.call("PUT", "/system/settings", fmt.Sprintf(`{"cluster":{"enabled":true,"redis_addr":"127.0.0.1:%d","redis_password":"secret-example","node_id":"node-a","sync_interval_sec":1},"prometheus_token":"secret-token","digest_hour":0}`, freePort(t)), 200)
	for _, out := range []map[string]any{v, f.call("GET", "/system/settings", "", 200), f.call("GET", backupExportPath, "", 200)} {
		b, _ := json.Marshal(out)
		if strings.Contains(string(b), "secret-") {
			t.Fatal("leaked settings credentials")
		}
	}
	if v["digest_hour"] != float64(0) || v["prometheus_token_set"] != true || v["cluster"].(map[string]any)["redis_password_set"] != true {
		t.Fatal(v)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		status := f.call("GET", "/system/cluster/status", "", 200)
		if status["enabled"] == true && status["connected"] == false && status["node_id"] == "node-a" && status["last_error"] != "" && status["last_error"] != "connecting" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(status)
		}
		time.Sleep(20 * time.Millisecond)
	}
	f.probe("/", 200)
	f.call("PUT", "/system/settings", `{"cluster":{"enabled":false,"redis_password":""},"prometheus_token":""}`, 200)
	cfg, err := f.s.Store.Settings()
	if err != nil || cfg.PrometheusToken != "secret-token" || cfg.Cluster.RedisPassword != "secret-example" || f.s.cluster.Load() != nil {
		t.Fatal("disabled or secret retention failed", err)
	}
	f.call("PUT", "/system/settings", `{"digest_schedule":"hourly"}`, 400)
	f.call("PUT", "/system/settings", `{"digest_hour":25}`, 400)
	f.call("PUT", "/system/settings", `{"cluster":{"redis_addr":"localhost:4321"}}`, 400)
}
