package api

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestOperatorUpstreams(t *testing.T) {
	f := setup(t)
	const path = "/sites/site-1"
	const local = "http://127.0.0.1:9443"
	const public = "https://origin.example.com"
	f.call("PUT", path, `{"upstreams":[{"url":"`+local+`"},{"url":"http://10.1.2.3"}]}`, 200)
	f.call("POST", "/system/users", `{"username":"ops","password":"ops-password","role":"operator"}`, 200)
	f.token = f.call("POST", "/auth/login", `{"username":"ops","password":"ops-password"}`, 200)["token"].(string)
	f.call("PATCH", path+"/mode", `{"mode":"observe"}`, 200)
	if site := f.call("PUT", path, `{"name":"renamed"}`, 200); site["upstream"] != local || site["name"] != "renamed" {
		t.Fatal("unrelated edit lost the configured upstream")
	}
	// Existing URLs can be reordered within this site, never copied to a new one.
	f.call("PUT", path, `{"upstreams":[{"url":"http://10.1.2.3"},{"url":"`+local+`"}]}`, 200)
	body := fmt.Sprintf(`{"name":"new","listen_port":%d,"domains":["new.example.com"],"upstream":%q}`, freePort(t), local)
	f.call("POST", "/sites", body, 403)
	f.call("PUT", path, `{"upstream":"`+public+`"}`, 200)
	for _, raw := range []string{
		local, "http://169.254.169.254", "http://10.0.0.1", "http://localhost:8080", "http://[::1]:9443",
		"http://172.31.0.1", "http://192.168.1.1", "http://[fc00::1]", "http://[fe80::1%25en0]",
		"http://100.100.100.200", "http://100.64.0.1", "http://0.0.0.0", "http://[::]", "http://[::ffff:127.0.0.1]",
		"http://127.1", "http://0177.0.0.1", "http://0x7f000001", "http://2130706433", "http://0x7f.1",
		"http://a.LOCALHOST.", "http://api.local", "http://db.internal", "http://metadata.google.internal",
		"http://METADATA.GOOG.", "http://instance-data", "http://:80", "http://localhost。", "http://１２７.０.０.１",
	} {
		t.Run(raw, func(t *testing.T) {
			op := *f
			op.t = t
			op.call("PUT", path, fmt.Sprintf(`{"upstream":%q}`, raw), 403)
		})
	}
	f.call("PUT", path, `{"upstreams":[{"url":"`+public+`"},{"url":"`+local+`"}]}`, 403)
	f.call("PUT", path, `{"upstream":"`+local+`","upstreams":[{"url":"`+public+`"}]}`, 403)
	saved, err := f.s.Store.Site("site-1")
	if err != nil || saved.Upstream != public || len(saved.Upstreams) != 1 {
		t.Fatal("rejected edits changed the saved origin", err)
	}
	f.call("POST", "/sites", strings.Replace(body, local, public, 1), 200)
}

func TestGlobalAutoTLSGate(t *testing.T) {
	f := setup(t)
	defaults := f.call("GET", "/system/settings", "", 200)
	if defaults["auto_tls_open"] != false || defaults["acme_staging"] != true || defaults["acme_http_port"] != float64(80) || defaults["alert_on_attack"] != false || defaults["alert_min_interval_sec"] != float64(60) {
		t.Fatal(defaults)
	}
	for _, data := range []string{`{"acme_http_port":0}`, `{"acme_http_port":65536}`, `{"alert_min_interval_sec":-1}`} {
		f.call("PUT", "/system/settings", data, 400)
	}
	for _, method := range []string{"POST", "PUT"} {
		path := "/api/v1/sites"
		if method == "PUT" {
			path += "/site-1"
		}
		req := httptest.NewRequest(method, path, strings.NewReader(`{"auto_tls":true}`))
		req.Header.Set("Authorization", "Bearer "+f.token)
		w := httptest.NewRecorder()
		f.s.ServeHTTP(w, req)
		if w.Code != 400 || !strings.Contains(w.Body.String(), "管理员尚未开放自动证书申请，请先在系统设置中开启") {
			t.Fatal(w.Code, w.Body)
		}
	}
	port := freePort(t)
	f.call("PUT", "/system/settings", fmt.Sprintf(`{"auto_tls_open":true,"acme_http_port":%d}`, port), 200)
	s := f.call("POST", "/sites", fmt.Sprintf(`{"name":"TLS","domains":["www.example.org"],"auto_tls":true,"tls_enabled":true,"upstream":"http://localhost","listen_port":%d,"cert_status":"active","cert_issuer":"forged"}`, freePort(t)), 200)
	if s["auto_tls"] != true || s["cert_status"] != "none" || s["cert_issuer"] != "" || !slices.Contains(f.s.proxy.Ports(), port) {
		t.Fatal(s)
	}
	path := "/sites/" + s["id"].(string)
	f.call("PUT", path, `{"auto_tls":true}`, 200)
	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	f.call("PUT", "/system/settings", fmt.Sprintf(`{"acme_http_port":%d}`, busy.Addr().(*net.TCPAddr).Port), 400)
	if f.call("GET", "/system/settings", "", 200)["acme_http_port"] != float64(port) || !slices.Contains(f.s.proxy.Ports(), port) {
		t.Fatal("failed bind modified saved configuration")
	}
	f.call("PUT", "/system/settings", `{"auto_tls_open":false}`, 200)
	if slices.Contains(f.s.proxy.Ports(), port) {
		t.Fatal("challenge-only port left open")
	}
	f.call("PUT", path, `{"auto_tls":true}`, 400)
	if data := f.call("PUT", path, `{"name":"renamed"}`, 200); data["auto_tls"] != true {
		t.Fatal(data)
	}
	f.call("PUT", path, `{"auto_tls":false,"tls_enabled":false}`, 200)
}

func TestManualCertificateStatus(t *testing.T) {
	f := setup(t)
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	defer ts.Close()
	pair := ts.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf := ts.Certificate()
	input, _ := json.Marshal(map[string]any{
		"tls_enabled": true,
		"cert_pem":    string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})),
		"key_pem":     string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})),
		"cert_issuer": "forged", "cert_expires_at": "forged",
	})
	saved := f.call("PUT", "/sites/site-1", string(input), 200)
	status := f.call("GET", "/sites/site-1/cert/status", "", 200)
	list := f.call("GET", "/sites", "", 200)["items"].([]any)
	issuer := leaf.Issuer.CommonName
	if issuer == "" {
		issuer = leaf.Issuer.String()
	}
	for _, v := range []map[string]any{saved, status, list[0].(map[string]any)} {
		if v["cert_status"] != "manual" || v["cert_issuer"] != issuer || v["cert_expires_at"] != leaf.NotAfter.UTC().Format(time.RFC3339) || v["auto_tls"] != false {
			t.Errorf("cert fields %v %v %v", v["cert_status"], v["cert_issuer"], v["cert_expires_at"])
		}
	}
	if status["key_pem"] != nil || status["last_error"] != "" {
		t.Fatal("invalid status response")
	}
	echo, err := json.Marshal(list[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, site := range []map[string]any{
		saved, list[0].(map[string]any),
		f.call("PUT", "/sites/site-1", string(echo), 200),
		f.call("PATCH", "/sites/site-1/mode", `{"mode":"protect"}`, 200),
	} {
		if site["key_pem"] != "" || site["key_pem_set"] != true {
			t.Fatal("admin site response did not redact private key")
		}
	}
	stored, err := f.s.Store.Site("site-1")
	if err != nil || stored.KeyPEM != string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})) {
		t.Fatal("echoing the redacted site lost the private key", err)
	}
	cleared := f.call("PUT", "/sites/site-1", `{"tls_enabled":false,"key_pem":"","key_pem_set":true}`, 200)
	if cleared["key_pem_set"] != nil {
		t.Fatal("client was able to forge key_pem_set")
	}
	f.call("GET", "/sites/missing/cert/status", "", 404)
}

func TestAdminClearSiteKey(t *testing.T) {
	f := setup(t)
	for _, body := range []string{`{"clear_key_pem":true}`, `{"cert_pem":""}`} {
		f.call("PUT", "/sites/site-1", `{"cert_pem":"certificate","key_pem":"private"}`, 200)
		res := f.call("PUT", "/sites/site-1", body, 200)
		saved, err := f.s.Store.Site("site-1")
		if err != nil || saved.KeyPEM != "" || res["key_pem_set"] != nil {
			t.Fatal("private key not cleared", err)
		}
	}
}

func TestIndependentRoomChallenge(t *testing.T) {
	f := setup(t)
	const path = "/sites/site-1"
	update := func(body string, want bool) {
		t.Helper()
		site := f.call("PUT", path, body, 200)
		if site["waiting_room"].(map[string]any)["require_challenge"] != want {
			t.Fatal("wrong admission setting", site["waiting_room"])
		}
	}
	update(`{"waiting_room":{"enabled":true,"path_pattern":"/shop"},"bot_challenge":{"enabled":true,"always_on":false}}`, false)
	f.visit("/shop", "", "", nil, 200)
	update(`{"waiting_room":{"require_challenge":true},"bot_challenge":{"enabled":false}}`, true)
	f.call("PUT", path, `{"waiting_room":{"require_challenge":null}}`, 400)
	update(`{"waiting_room":{"max_concurrent":7}}`, true)
	f.visit("/shop", "", "", nil, 429)
	f.visit("/outside", "", "", nil, 200)
	update(`{"waiting_room":{"require_challenge":false}}`, false)
	update(`{"bot_challenge":{"enabled":true,"always_on":true}}`, false)
	f.visit("/shop", "", "", nil, 429)
	f.visit("/outside", "", "", nil, 429)
	update(`{"bot_challenge":{"enabled":false,"always_on":false}}`, false)
	f.visit("/shop", "", "", nil, 200)
	f.call("POST", "/rules/custom", `{"name":"shop","action":"challenge","conditions":[{"field":"uri","operator":"eq","value":"/shop"}]}`, 200)
	f.visit("/shop", "", "", nil, 429)
}

func TestWaitingRoomAPI(t *testing.T) {
	f := setup(t)
	f.call("PUT", "/sites/site-1", `{"waiting_room":{"exclude_routes":"GET /shop/*"}}`, 400)
	f.call("PUT", "/sites/site-1", `{"waiting_room":{"exclude_routes":"POST /api/mcp"}}`, 200)
	updated := f.call("PUT", "/sites/site-1", `{"waiting_room":{"enabled":true}}`, 200)
	if updated["waiting_room"].(map[string]any)["exclude_routes"] != "POST /api/mcp" {
		t.Fatal("unrelated edit lost exclusions")
	}
	cleared := f.call("PUT", "/sites/site-1", `{"waiting_room":{"exclude_routes":""}}`, 200)
	if _, ok := cleared["waiting_room"].(map[string]any)["exclude_routes"]; ok {
		t.Fatal("empty exclusions must be omitted from snapshots")
	}
	f.call("PUT", "/sites/site-1", `{"waiting_room":{"max_concurrent":0}}`, 400)
	v := f.call("PUT", "/sites/site-1", `{"waiting_room":{"enabled":true,"max_concurrent":1,"path_pattern":"/shop","custom_title":"等候中"}}`, 200)
	if v["waiting_room"].(map[string]any)["session_ttl_sec"] != float64(300) {
		t.Fatal(v)
	}
	f.probe("/outside", 200)
	if body := f.probe("/shop", 200); !strings.Contains(body, `"path":"/shop"`) {
		t.Fatal(body)
	}
	resp, err := http.Get(f.url + "/shop")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(page), "等候中") || len(resp.Cookies()) != 1 || resp.Cookies()[0].Name != "__mogate_wr_ticket" {
		t.Fatal(string(page))
	}
	req, _ := http.NewRequest("GET", f.url+"/__mogate_wr/status", nil)
	req.AddCookie(resp.Cookies()[0])
	poll, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer poll.Body.Close()
	var st map[string]any
	if json.NewDecoder(poll.Body).Decode(&st) != nil || st["position"] != float64(1) || st["admitted"] != false {
		t.Fatal(st)
	}
	const base = "/sites/site-1/waiting-room/"
	stats := f.call("GET", base+"stats", "", 200)
	site := f.call("GET", "/sites", "", 200)["items"].([]any)[0].(map[string]any)
	for _, s := range []map[string]any{stats, site["waiting_room_stats"].(map[string]any)} {
		if s["active_users"] != float64(1) || s["queued_users"] != float64(1) || s["max_concurrent"] != float64(1) {
			t.Fatal(s)
		}
	}
	f.call("POST", base+"clear", "{}", 200)
	if v := f.call("GET", base+"stats", "", 200); v["active_users"] != float64(0) || v["queued_users"] != float64(0) {
		t.Fatal(v)
	}
	f.call("POST", "/sites/missing/waiting-room/clear", "{}", 404)
}

func TestEncryptPreviewAPI(t *testing.T) {
	f := setup(t)
	const path = "/sites/site-1/encrypt-preview"
	const sample = "<h1>原始页面标记</h1>"
	const request = `{"sample_html":"<h1>原始页面标记</h1>","encrypt_html":true,"anti_debug":true}`
	a := f.call("POST", path, request, 200)
	b := f.call("POST", path, request, 200)
	wrapped := a["encrypted_html"].(string)
	if strings.Contains(wrapped, "原始页面标记") || !strings.Contains(wrapped, "document.write(") || !strings.Contains(wrapped, "console.warn") ||
		a["original_bytes"] != float64(len(sample)) || a["encrypted_bytes"] != float64(len(wrapped)) || len(a["key_fingerprint"].(string)) != 8 || wrapped == b["encrypted_html"] {
		t.Fatal(a)
	}
	plain := f.call("POST", path, `{"sample_html":"test","encrypt_html":false}`, 200)
	if plain["encrypted_html"] != "test" || plain["key_fingerprint"] != "" {
		t.Fatal(plain)
	}
	f.call("POST", path, "{}", 400)
	f.call("POST", "/sites/missing/encrypt-preview", request, 404)
}

func TestMaintenanceHotReload(t *testing.T) {
	f := setup(t)
	const site = "/sites/site-1"
	f.call("PUT", site, `{"maintenance":{"allow_ips":["127.0.0.1/33"]}}`, 400)
	f.call("PATCH", site+"/mode", `{"mode":"bad"}`, 400)
	f.call("POST", "/rules/custom", `{"name":"deny","site_id":"site-1","conditions":[{"field":"uri","operator":"prefix","value":"/deny"}]}`, 200)
	for _, tc := range []struct {
		mode string
		want int
	}{
		{"protect", 403}, {"observe", 200}, {"maintenance", 403}, {"bypass", 200}, {"protect", 403},
	} {
		v := f.call("PATCH", site+"/mode", fmt.Sprintf(`{"mode":%q}`, tc.mode), 200)
		if v["mode"] != tc.mode || v["maintenance"].(map[string]any)["title"] != "站点正在升级维护中" {
			t.Fatal(v)
		}
		f.probe("/deny", tc.want)
		f.probe("/ok", 200)
	}
	f.call("PUT", site, `{"maintenance":{"allow_ips":[],"title":"更新中","subtitle":"升级服务","estimated_time":"明早恢复"}}`, 200)
	f.call("PATCH", site+"/mode", `{"mode":"maintenance"}`, 200)
	body := f.probe("/deny", 503)
	for _, want := range []string{"更新中", "升级服务", "明早恢复"} {
		if !strings.Contains(body, want) {
			t.Fatal(body)
		}
	}
	f.call("PATCH", site+"/mode", `{"mode":"maintenance","maintenance":{"allow_ips":["127.0.0.0/8"]}}`, 200)
	f.probe("/ok", 200)
	f.probe("/deny", 403)
	f.call("PATCH", site+"/mode", `{"mode":"maintenance","maintenance":{"allow_ips":["bad"]}}`, 400)
	f.probe("/ok", 200)
}

func TestVibeGuardAndDLPFeatures(t *testing.T) {
	f := setup(t)
	const path = "/sites/site-1"
	const input = `{"vibe_guard":{"enabled":true,"block_debug_endpoints":true,"block_source_maps":false,"block_graphql_introspect":true,"ai_bot_policy":"block","adaptive_ban":true,"adaptive_threshold":7,"adaptive_window_sec":90,"adaptive_ban_sec":600},"dlp":{"enabled":true,"errors_only":true,"exclude_paths":["/api/token","/public/"]}}`
	check := func(site map[string]any) {
		t.Helper()
		v := site["vibe_guard"].(map[string]any)
		d := site["dlp"].(map[string]any)
		if v["enabled"] != true || v["block_debug_endpoints"] != true || v["block_source_maps"] != false || v["block_graphql_introspect"] != true || v["ai_bot_policy"] != "block" || v["adaptive_ban"] != true || v["adaptive_threshold"] != float64(7) || v["adaptive_window_sec"] != float64(90) || v["adaptive_ban_sec"] != float64(600) || d["errors_only"] != true || !slices.Equal(d["exclude_paths"].([]any), []any{"/api/token", "/public/"}) {
			t.Fatal(v, d)
		}
	}
	check(f.call("PUT", path, input, 200))
	for _, body := range []string{`{"vibe_guard":{"ai_bot_policy":"allow"}}`, `{"vibe_guard":{"adaptive_threshold":1}}`, `{"vibe_guard":{"adaptive_window_sec":3601}}`, `{"vibe_guard":{"adaptive_ban_sec":29}}`, `{"dlp":{"exclude_paths":["/ok","relative"]}}`, `{"dlp":{"exclude_paths":[""]}}`} {
		f.call("PUT", path, body, 400)
	}
	check(f.call("GET", "/sites", "", 200)["items"].([]any)[0].(map[string]any))
}

func TestVibeBotPolicies(t *testing.T) {
	f := setup(t)
	const path = "/sites/site-1"
	check := func(site map[string]any, want ...string) {
		t.Helper()
		policies := site["vibe_guard"].(map[string]any)["ai_bot_policies"].(map[string]any)
		for i, k := range []string{"search", "training", "user", "other"} {
			if policies[k] != want[i] {
				t.Fatalf("got %v, want %v", policies, want)
			}
		}
	}
	check(f.call("PUT", path, `{"vibe_guard":{"enabled":true}}`, 200), "allow", "block", "allow", "challenge")
	for _, legacy := range []string{"off", "challenge", "block"} {
		site := f.call("PUT", path, `{"vibe_guard":{"ai_bot_policy":"`+legacy+`"}}`, 200)
		if legacy == "off" {
			legacy = "allow"
		}
		check(site, legacy, legacy, legacy, legacy)
	}
	check(f.call("PUT", path, `{"vibe_guard":{"ai_bot_policies":{"search":"allow","other":"challenge"}}}`, 200), "allow", "block", "block", "challenge")
	check(f.call("PUT", path, `{"vibe_guard":{"ai_bot_policies":{"user":"allow"}}}`, 200), "allow", "block", "allow", "challenge")
	for _, value := range []string{`{"search":"bad"}`, `{"training":""}`, `{"user":false}`, `{"other":null}`, `{"unknown":"allow"}`, `null`} {
		f.call("PUT", path, `{"vibe_guard":{"ai_bot_policies":`+value+`}}`, 400)
	}
	check(f.call("GET", "/sites", "", 200)["items"].([]any)[0].(map[string]any), "allow", "block", "allow", "challenge")
}
