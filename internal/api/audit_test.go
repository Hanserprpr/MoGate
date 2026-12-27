package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAuditAPI(t *testing.T) {
	f := setup(t)
	f.call("PUT", "/system/settings", `{"real_ip_mode":"xff","trusted_proxies":["127.0.0.1/32"]}`, 200)
	req := httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader(`{"username":"bad\naccount","password":"secret-login-marker"}`))
	req.RemoteAddr = "127.0.0.1:9000"
	req.Header.Set("X-Forwarded-For", "192.0.2.1, 8.8.8.8")
	w := httptest.NewRecorder()
	f.s.ServeHTTP(w, req)
	if w.Code != 401 {
		t.Fatal(w.Code)
	}
	f.call("POST", "/auth/login", `{"password":`, 400)
	f.call("PUT", "/auth/password", `{"old_password":"bad","new_password":"secret-password-marker"}`, 401)
	f.call("PUT", "/sites/site-1", `{"name":"审计测试","key_pem":"secret-key-marker"}`, 200)
	f.call("PATCH", "/sites/site-1/mode", `{"mode":"observe"}`, 200)
	f.call("DELETE", "/rules/ip/nonexistent", "", 404)
	f.call("POST", "/system/backup/import", `{"mode":"invalid","backup":{"api_key":"secret-backup-marker"}}`, 400)

	audit := f.call("GET", "/system/audit", "", 200)
	if audit["total"] != float64(9) || audit["page_size"] != float64(20) || audit["page"] != float64(1) {
		t.Fatal(audit)
	}
	raw, err := json.Marshal(audit)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{testAdminPassword, "secret-", f.token} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("credential leaked into audit log")
		}
	}
	rows := audit["items"].([]any)
	for index, expected := range []struct{ action, status string }{
		{"backup.import", "failed"}, {"rule.ip.delete", "failed"}, {"site.mode", "success"}, {"site.update", "success"},
		{"auth.password", "failed"}, {"auth.login", "failed"}, {"auth.login", "failed"}, {"settings.update", "success"}, {"auth.login", "success"},
	} {
		entry := rows[index].(map[string]any)
		if entry["action"] != expected.action || entry["status"] != expected.status || entry["detail"] == "" || entry["target"] == "" {
			t.Errorf("row %d: %+v", index, entry)
		}
	}
	filtered := f.call("GET", "/system/audit?action=auth.login&q=BADACCOUNT&page=1&page_size=1", "", 200)
	if filtered["total"] != float64(1) {
		t.Fatal(filtered)
	}
	actor := filtered["items"].([]any)[0].(map[string]any)
	if actor["username"] != "badaccount" || actor["client_ip"] != "8.8.8.8" {
		t.Fatal(actor)
	}
	f.call("GET", "/system/audit?page=-1", "", 400)
	f.call("GET", "/system/audit?page_size=bad", "", 400)
	f.token = ""
	f.call("GET", "/system/audit", "", 401)
}
