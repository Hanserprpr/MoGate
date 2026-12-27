package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestSiteAuthGateSecrets(t *testing.T) {
	f := setup(t)
	const endpoint = "/sites/site-1"
	for _, invalid := range []string{
		`{"auth_gate":{"enabled":true,"password_hash":"forged"}}`,
		`{"auth_gate":{"exclude_paths":["bad"]}}`,
		`{"security_headers":{"csp":"bad\r\nvalue"}}`,
		`{"https_port":65536}`,
		`{"upload_guard":{"max_body_mb":-1}}`,
	} {
		f.call("PUT", endpoint, invalid, 400)
	}
	const credential = `"auth_gate":{"enabled":true,"username":"guest","password":"site-secret","exclude_paths":["/health"]}`
	first := f.call("PUT", endpoint, "{"+credential+"}", 200)
	saved, err := f.s.Store.Site("site-1")
	if err != nil || bcrypt.CompareHashAndPassword([]byte(saved.AuthGate.PasswordHash), []byte("site-secret")) != nil {
		t.Fatal("credential not persisted")
	}
	f.probe("/private", 401)
	f.probe("/health", 200)
	edited := f.call("PUT", endpoint, `{"auth_gate":{"password_set":false,"password_hash":"forged","title":"Hello"}}`, 200)
	patched := f.call("PATCH", endpoint+"/mode", `{"mode":"protect"}`, 200)
	after, err := f.s.Store.Site("site-1")
	if err != nil || saved.AuthGate.PasswordHash != after.AuthGate.PasswordHash {
		t.Fatal("unexpected password overwrite")
	}
	created := f.call("POST", "/sites", fmt.Sprintf(`{"name":"new","domains":["new.test"],"upstream":"http://localhost","listen_port":%d,%s}`, freePort(t), credential), 200)
	listed := f.call("GET", "/sites", "", 200)["items"].([]any)[0].(map[string]any)
	for _, site := range []map[string]any{first, edited, patched, created, listed} {
		a := site["auth_gate"].(map[string]any)
		if a["password"] != nil || a["password_hash"] != nil || a["password_set"] != true || a["ttl_sec"] != float64(86400) {
			t.Fatal("invalid redacted auth gate")
		}
	}
	for _, req := range []struct{ method, body string }{
		{"GET", ""},
		{"POST", secretExportBody},
	} {
		b := f.call(req.method, "/system/backup/export", req.body, 200)
		raw, _ := json.Marshal(b)
		if strings.Contains(string(raw), saved.AuthGate.PasswordHash) || strings.Contains(string(raw), "site-secret") {
			t.Fatal("backup leaked gate password")
		}
	}
}

func TestOperatorSiteKeyRedaction(t *testing.T) {
	f := setup(t)
	const path = "/sites/site-1"
	cert, key := testAlertCertificate(t)
	f.call("PUT", path, fmt.Sprintf(`{"tls_enabled":true,"key_pem":%q,"cert_pem":%q}`, key, cert), 200)
	f.call("POST", "/system/users", `{"username":"ops","password":"ops-password","role":"operator"}`, 200)
	f.token = f.call("POST", "/auth/login", `{"username":"ops","password":"ops-password"}`, 200)["token"].(string)
	f.call("PUT", path, `{"clear_key_pem":true}`, 403)
	for _, site := range []map[string]any{
		f.call("GET", "/sites", "", 200)["items"].([]any)[0].(map[string]any),
		f.call("PUT", path, `{"key_pem":"","name":"operator renamed"}`, 200),
		f.call("PATCH", path+"/mode", `{"mode":"protect"}`, 200),
	} {
		if site["key_pem"] != "" || site["key_pem_set"] != true {
			t.Fatal("incorrect operator private key redaction")
		}
	}
	saved, err := f.s.Store.Site("site-1")
	if err != nil || saved.KeyPEM != key {
		t.Fatal("operator lost private key")
	}
}
