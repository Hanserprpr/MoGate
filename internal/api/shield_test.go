package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAPIShieldProxy(t *testing.T) {
	f := setup(t)
	const path = "/api-shield/schemas/site-1"
	f.probe("/api/users/42?secret=yes", 200)
	f.probe("/api/users/71", 200)
	if got := f.call("GET", path, "", 200); got["enabled"] != false {
		t.Fatal(got)
	}
	spec := `{"openapi":"3.0.1","paths":{"/api/users/{id}":{"get":{}}}}`
	f.call("PUT", path, spec, 200)
	f.call("PUT", path, `{"enabled":true,"strict_mode":true,"action":"block"}`, 200)
	f.call("PUT", path, `{"raw_spec":"bad"}`, 400)
	f.probe("/api/users/99", 200)
	id := f.probe("/api/admin", 403)
	event := f.call("GET", "/events/"+id, "", 200)
	if event["engine"] != "apishield" || event["attack_type"] != "ShadowAPI" || event["action"] != "blocked" {
		t.Fatal(event)
	}
	data := f.call("GET", "/api-shield/endpoints?site_id=site-1&q=USERS", "", 200)
	e := data["items"].([]any)[0].(map[string]any)
	if e["requests"] != float64(3) || e["in_schema"] != true || e["path_template"] != "/api/users/:id" || e["last_status"] != float64(200) {
		t.Fatal(e)
	}
	data = f.call("GET", "/api-shield/endpoints?shadow_only=true", "", 200)
	e = data["items"].([]any)[0].(map[string]any)
	if data["total"] != float64(1) || data["shadow_count"] != float64(1) || e["last_status"] != float64(403) || e["blocked"] != float64(1) {
		t.Fatal(data)
	}
	f.call("PUT", path, `{"routes":[{"method":"GET","path":"/api/admin"}],"action":"observe"}`, 200)
	f.probe("/api/users/99", 200)
	if n := f.call("GET", "/events?engine=apishield&action=observed", "", 200)["total"]; n != float64(1) {
		t.Fatal(n)
	}
	f.probe("/api/.env", 403)
	f.call("GET", "/api-shield/schemas/unknown", "", 404)
}

func TestPresetPatchLifecycle(t *testing.T) {
	f := setup(t)
	if got := f.call("GET", "/rules/presets", "", 200)["items"].([]any); len(got) != 7 {
		t.Fatal(got)
	}
	f.call("PUT", "/rules/presets/discourse", `{"enabled":true}`, 400)
	f.call("PUT", "/rules/presets/discourse", `{"enabled":true,"site_id":"*"}`, 400)
	if v := f.call("PUT", "/rules/presets/discourse", `{"enabled":true,"site_id":"site-1"}`, 200); v["site_id"] != "site-1" || v["enabled"] != true {
		t.Fatal(v)
	}
	f.call("PUT", "/rules/presets/discourse", `{"enabled":false}`, 200)
	const rich = "/wp-admin/edit?content=%3Ciframe%20src%3D%22%2Fvideo%22%3E%3C%2Fiframe%3E"
	f.probe(rich, 403)
	f.call("PUT", "/rules/presets/wordpress", `{"enabled":true,"site_id":"site-1"}`, 200)
	f.probe(rich, 200)
	f.call("PUT", "/rules/presets/grafana", `{"enabled":true,"site_id":"gone"}`, 400)
	f.probe("/.env", 403)
	f.probe("/.env", 403)
	patches := f.call("GET", "/rules/patches", "", 200)["items"].([]any)
	if len(patches) != 5 || patches[3].(map[string]any)["hits_24h"] != float64(2) {
		t.Fatal(patches)
	}
	f.call("DELETE", "/rules/patches/cve-2024-3094-probe", "", 400)
	f.call("PUT", "/rules/patches/cve-2024-3094-probe", `{"enabled":false}`, 200)
	// CRS independently protects .env even after the direct patch is disabled.
	fallback := f.probe("/.env", 403)
	if e := f.call("GET", "/events/"+fallback, "", 200); e["rule_id"] == "710004" {
		t.Fatal("disabled patch still active")
	}
	f.call("POST", "/rules/patches", `{"name":"bad","seclang":"SecRuleEngine Off"}`, 400)
	f.call("POST", "/rules/patches", `{"name":"bad","source_url":"http://127.0.0.1/"}`, 400)
	data, _ := json.Marshal(map[string]string{"name": "test", "seclang": `SecRule REQUEST_URI "@contains /protected" "id:770001,phase:1,deny,status:403,msg:'test'"`})
	patch := f.call("POST", "/rules/patches", string(data), 200)
	id := patch["id"].(string)
	f.probe("/protected", 403)
	f.call("PUT", "/rules/patches/"+id, `{"seclang":"invalid"}`, 400)
	f.call("POST", "/rules/patches/"+id+"/sync", "", 400)
	f.probe("/protected", 403)
	f.call("PUT", "/api-shield/schemas/site-1", `{"enabled":true,"strict_mode":true,"routes":[{"path":"/api/known","method":"GET"}]}`, 200)
	b := f.call("GET", backupExportPath, "", 200)
	f.call("DELETE", "/rules/patches/"+id, "", 200)
	f.probe("/protected", 200)
	f.restore(b, "replace", 200)
	if err := f.s.Reload(); err != nil {
		t.Fatal(err)
	}
	f.probe("/protected", 403)
	f.probe("/api/new", 403)
	f.probe(rich, 200)
}

func TestSubscriptionGuards(t *testing.T) {
	for _, a := range []string{"127.0.0.1:80", "[::1]:443", "[::ffff:10.0.0.1]:80", "[fc00::1]:123", "[fe80::1]:80", "169.254.169.254:80", "100.100.100.200:80", "192.168.0.1:80", "[64:ff9b::7f00:1]:80"} {
		if publicDestination(a) {
			t.Errorf("allowed %s", a)
		}
	}
	if !publicDestination("8.8.8.8:443") {
		t.Error("public address blocked")
	}
	for _, raw := range []string{"file:///etc/passwd", "https://user@example.com", "http://[::1]/", "http://127.0.0.1/"} {
		if _, err := fetchPatch(t.Context(), newPatchClient(), raw); err == nil {
			t.Error(raw)
		}
	}
	if _, err := readPatch(strings.NewReader(strings.Repeat("a", 65537))); err == nil {
		t.Error("oversized source")
	}
}

func TestCertAlertDedup(t *testing.T) {
	f := setup(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour), DNSNames: []string{"localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"tls_enabled": true, "cert_pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), "key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}))})
	if f.call("PUT", "/sites/site-1", string(body), 200)["cert_expiring_soon"] != true {
		t.Fatal("missing expiration")
	}
	var count atomic.Int32
	delivered := make(chan string, 5)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		count.Add(1)
		delivered <- string(b)
	}))
	defer hook.Close()
	f.call("PUT", "/system/settings", fmt.Sprintf(`{"alert_enabled":true,"alert_on_attack":false,"alert_webhook_url":%q}`, hook.URL), 200)
	select {
	case msg := <-delivered:
		if !strings.Contains(msg, "site-1") || strings.Contains(msg, "PRIVATE KEY") {
			t.Fatal(msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("missing webhook")
	}
	if err := f.s.Reload(); err != nil {
		t.Fatal(err)
	}
	f.s.checkCertificates()
	if count.Load() != 1 {
		t.Fatal("duplicate notification")
	}
	f.call("PUT", "/system/settings", `{"cert_expiry_alert_days":1}`, 200)
	if f.call("GET", "/sites/site-1/cert/status", "", 200)["cert_expiring_soon"] != false {
		t.Fatal("threshold not updated")
	}
	if ok, err := f.s.Store.ClaimCertAlert("site-1", time.Now().Add(25*time.Hour)); err != nil || !ok {
		t.Fatal(ok, err)
	}
}

func TestPatchSubscriptionSync(t *testing.T) {
	f := setup(t)
	var revision atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch n := revision.Load(); n {
		case 2:
			io.WriteString(w, `SecRule REQUEST_URI "@rx [" "id:777001,phase:1,deny,status:403"`)
		case 3:
			http.Redirect(w, r, "/other", http.StatusFound)
		default:
			fmt.Fprintf(w, `SecRule REQUEST_URI "@contains /sync-%d" "id:777001,phase:1,deny,status:403,msg:'subscription'"`, n)
		}
	}))
	defer server.Close()
	// The fixture uses a loopback-only upstream. Keep the production redirect,
	// response size and timeout checks, replacing only the socket transport.
	f.s.patchClient.Transport = server.Client().Transport
	v := f.call("POST", "/rules/patches", fmt.Sprintf(`{"name":"subscription","source_url":%q}`, server.URL), 200)
	path := "/rules/patches/" + v["id"].(string) + "/sync"
	f.probe("/sync-0", 403)
	revision.Store(1)
	f.call("POST", path, "", 200)
	f.probe("/sync-0", 200)
	f.probe("/sync-1", 403)
	for _, i := range []int32{2, 3} {
		revision.Store(i)
		f.call("POST", path, "", 400)
		if err := f.s.Reload(); err != nil {
			t.Fatal(err)
		}
		f.probe("/sync-1", 403)
	}
}

// Run alone without -race for a reproducible single-site resident set sample.
func TestSprint7Footprint(t *testing.T) {
	f := setup(t)
	site, err := f.s.Store.Site("site-1")
	if err != nil {
		t.Fatal(err)
	}
	before, _ := f.s.Hub.Current()
	for i := range 2000 {
		f.s.pipeline.RecordEndpoint(site, "GET", fmt.Sprintf("/api/books/list-%d", i), 200, false)
	}
	for range 50 {
		f.probe("/.env", 403)
	}
	events := f.call("GET", "/events?engine=coraza", "", 200)
	if events["total"] != float64(1) || events["items"].([]any)[0].(map[string]any)["repeat_count"] != float64(50) {
		t.Fatal(events)
	}
	if n := f.call("GET", "/dashboard/overview", "", 200)["kpi"].(map[string]any)["blocked_requests"]; n != float64(50) {
		t.Fatal(n)
	}
	entries, _ := f.s.pipeline.Endpoints("site-1", "", false)
	if len(entries) != 2000 {
		t.Fatal(len(entries))
	}
	after, _ := f.s.Hub.Current()
	t.Logf("one site: RSS initial %.1f MiB, after 2000 discovered routes and 50 blocked HTTP requests %.1f MiB", before.MemoryRSSMB, after.MemoryRSSMB)
}
