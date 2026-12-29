package api

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mogate/internal/engine"
	"mogate/internal/hub"
	"mogate/internal/model"
	"mogate/internal/proxy"
	"mogate/internal/storage"
)

type fixture struct {
	t     *testing.T
	s     *Server
	token string
	url   string
	port  int
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

const testAdminPassword = "test-only-Admin!42"
const testLogin = `{"username":"admin","password":"` + testAdminPassword + `"}`

func setup(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t, testAdminPassword)
	data := f.call("POST", "/auth/login", testLogin, 200)
	f.token = data["token"].(string)
	if _, ok := data["user"].(map[string]any)["PasswordHash"]; ok {
		t.Fatal("hash in response")
	}
	return f
}

func newFixture(t *testing.T, password string) *fixture {
	t.Helper()
	t.Setenv("MOGATE_ADMIN_PASSWORD", password)
	db, err := storage.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(echo))
	t.Cleanup(upstream.Close)
	sites, err := db.Sites()
	if err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	sites[0].ListenPort = port
	sites[0].Upstreams = nil
	sites[0].Upstream = upstream.URL + "/internal/echo"
	if err := db.SaveSite(sites[0]); err != nil {
		t.Fatal(err)
	}
	return startFixture(t, db, port)
}

func startFixture(t *testing.T, db *storage.Store, port int) *fixture {
	t.Helper()
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	h := hub.New()
	t.Cleanup(h.Close)
	p := engine.New()
	t.Cleanup(p.Close)
	tel := &Telemetry{Store: db, Hub: h}
	m := proxy.NewLoopback(p, tel)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := m.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	})
	s, err := New(tel, p, m, "")
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{t: t, s: s, url: fmt.Sprintf("http://127.0.0.1:%d", port), port: port}
}

func (f *fixture) call(method, path, body string, status int) map[string]any {
	f.t.Helper()
	req := httptest.NewRequest(method, "/api/v1"+path, strings.NewReader(body))
	if f.token != "" {
		req.Header.Set("Authorization", "Bearer "+f.token)
	}
	w := httptest.NewRecorder()
	f.s.ServeHTTP(w, req)
	var envelope struct {
		Code    int
		Message string
		Data    map[string]any
	}
	if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil || w.Code != status || status == 200 && (envelope.Code != 0 || envelope.Message != "ok") || status != 200 && envelope.Code == 0 {
		f.t.Fatalf("%s %s expected %d, got %d %s (%v)", method, path, status, w.Code, w.Body, err)
	}
	// Model a browser replacing its session after a successful 2FA change.
	if status == 200 && (path == "/auth/2fa/enable" || path == "/auth/2fa/disable") {
		f.token = envelope.Data["token"].(string)
	}
	return envelope.Data
}

func (f *fixture) probe(path string, status int) string {
	f.t.Helper()
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Get(f.url + path)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != status {
		f.t.Fatalf("probe %s%s: %d %v %.512s", f.url, path, resp.StatusCode, resp.Header, body)
	}
	if status == 403 || status == 429 {
		id := resp.Header.Get("X-MoGate-Event-ID")
		if id == "" || !strings.Contains(string(body), id) {
			f.t.Fatalf("missing ID in block page: %s", body)
		}
		return id
	}
	return string(body)
}

func TestAuth(t *testing.T) {
	f := setup(t)
	if me := f.call("GET", "/auth/me", "", 200); me["username"] != "admin" || len(me) != 2 {
		t.Fatal(me)
	}
	token := f.token
	f.token = ""
	f.call("GET", "/health", "", 200)
	f.call("GET", "/auth/me?token="+token, "", 401)
	f.call("GET", "/events/stream?token="+token, "", 401)
	f.call("POST", "/auth/login", `{"username":"admin","password":"wrong"}`, 401)
	f.token = token + "bad"
	f.call("GET", "/auth/me", "", 401)
	f.token = token
	f.call("PUT", "/auth/password", `{"old_password":"bad","new_password":"test-pass-123"}`, 401)
	f.call("PUT", "/auth/password", `{"old_password":"`+testAdminPassword+`","new_password":"test-pass-123"}`, 200)
	f.call("GET", "/auth/me", "", 401)
	f.call("POST", "/auth/login", `{"username":"admin","password":"test-pass-123"}`, 200)
}

func TestLiveActionsAndSelfTest(t *testing.T) {
	f := setup(t)
	if body := f.probe("/catalog?item=5", 200); !strings.Contains(body, `"path":"/catalog"`) || !strings.Contains(body, `"item":["5"]`) {
		t.Fatal(body)
	}
	f.call("POST", "/rules/ip", `{"confirm_permanent":true,"ip_cidr":"bad","list_type":"blacklist"}`, 400)
	rule := f.call("POST", "/rules/custom", `{"name":"local test","site_id":"site-1","conditions":[{"field":"uri","operator":"prefix","value":"/__mogate_selftest__"}]}`, 200)
	id := rule["id"].(string)
	test := func() map[string]any {
		return f.call("POST", "/engines/test", `{"site_id":"site-1","vectors":["sqli","xss","lfi","rce","scanner"]}`, 200)
	}
	rows := test()["results"].([]any)
	if len(rows) != 5 {
		t.Fatal(rows)
	}
	for _, v := range rows {
		row := v.(map[string]any)
		if row["blocked"] != true || row["rule_id"] != id || row["engine"] != "custom" {
			t.Fatal(row)
		}
	}
	path := "/__mogate_selftest__"
	loopback := f.probe(path+"?local=1", 403)
	f.call("POST", "/events/"+loopback+"/ban-ip", `{"duration_seconds":300}`, 400)
	f.call("PUT", "/system/settings", `{"real_ip_mode":"xff"}`, 200)
	const client = "192.0.2.7"
	res, _ := f.visit(path+"?sample=1", client, "", nil, 403)
	event := res.Header.Get("X-MoGate-Event-ID")
	detail := f.call("GET", "/events/"+event, "", 200)
	if detail["client_ip"] != client || !strings.Contains(detail["raw_request"].(string), "sample=1") {
		t.Fatal(detail)
	}
	list := f.call("GET", "/events?engine=custom&action=blocked&page_size=2&q=sample", "", 200)
	if list["total"] != float64(1) || list["items"].([]any)[0].(map[string]any)["raw_request"] != nil {
		t.Fatal(list)
	}
	f.call("POST", "/events/"+event+"/whitelist", `{"scope":"rule_path","note":"only this rule"}`, 200)
	f.visit(path+"?sample=2", client, "", nil, 200)
	ban := f.call("POST", "/events/"+event+"/ban-ip", `{"duration_seconds":300,"reason":"test"}`, 200)
	if ban["expires_at"] == nil {
		t.Fatal(ban)
	}
	f.visit(path, client, "", nil, 403)
	f.call("POST", "/events/"+event+"/whitelist", `{"scope":"path"}`, 200)
	f.visit(path, client, "", nil, 200)
	f.visit("/other", client, "", nil, 403)
	f.call("POST", "/events/"+event+"/whitelist", `{"scope":"ip"}`, 200)
	f.visit("/other", client, "", nil, 200)
	if rules, err := f.s.Store.IPRules(); err != nil || len(rules) != 2 {
		t.Fatal(rules, err)
	}
	if rules, err := f.s.Store.CustomRules(); err != nil || len(rules) != 3 {
		t.Fatal(rules, err)
	}
	f.call("DELETE", "/rules/ip/"+ban["id"].(string), "", 200)
	f.call("DELETE", "/rules/custom/"+id, "", 200)
	overview := f.call("GET", "/dashboard/overview?range=1h", "", 200)
	kpi := overview["kpi"].(map[string]any)
	if kpi["blocked_requests"].(float64) < 8 || kpi["unique_attack_ips"] != float64(1) || overview["excluded_ip_hits"] != float64(6) {
		t.Fatal(kpi, overview["excluded_ip_hits"])
	}
}

func TestSiteReloadAndCC(t *testing.T) {
	f := setup(t)
	listen, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	f.call("PUT", "/sites/site-1", fmt.Sprintf(`{"listen_port":%d}`, listen.Addr().(*net.TCPAddr).Port), 400)
	f.probe("/", 200)
	cc := f.call("POST", "/rules/cc", `{"name":"limit","path_pattern":"/limited","window_seconds":45,"max_requests":1}`, 200)
	f.probe("/limited", 200)
	f.probe("/limited", 403)
	f.call("PATCH", "/sites/site-1/mode", `{"mode":"observe"}`, 200)
	f.probe("/limited", 200)
	if n := f.call("GET", "/events?action=observed", "", 200)["total"]; n != float64(1) {
		t.Fatal(n)
	}
	f.call("PATCH", "/sites/site-1/mode", `{"mode":"bypass"}`, 200)
	f.probe("/limited", 200)
	f.call("PUT", "/rules/cc/"+cc["id"].(string), `{"max_requests":0}`, 400)
	f.call("DELETE", "/rules/cc/"+cc["id"].(string), "", 200)
	port := freePort(t)
	site := f.call("POST", "/sites", fmt.Sprintf(`{"name":"second","listen_port":%d,"domains":["local.test"],"upstream":"%s"}`, port, f.url), 200)
	if len(f.s.proxy.Ports()) != 2 {
		t.Fatal(f.s.proxy.Ports())
	}
	f.call("DELETE", "/sites/"+site["id"].(string), "", 200)
	if ports := f.s.proxy.Ports(); len(ports) != 1 || ports[0] != f.port {
		t.Fatal(ports)
	}
}

func TestEngineSettingsAlertAndStream(t *testing.T) {
	f := setup(t)
	for _, path := range []string{"/sites", "/rules/custom", "/rules/ip", "/rules/cc", "/rules/coraza/groups", "/engines", "/engines/crowdsec/decisions", "/system/settings", "/system/health"} {
		f.call("GET", path, "", 200)
	}
	f.call("PUT", "/rules/coraza/groups/sqli", `{"enabled":false}`, 200)
	f.call("PUT", "/rules/coraza/settings", `{"paranoia_level":5}`, 400)
	f.call("PUT", "/rules/coraza/settings", `{"paranoia_level":2}`, 200)
	lapi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{"new":[],"deleted":[]}`) }))
	defer lapi.Close()
	f.call("PUT", "/engines/crowdsec", fmt.Sprintf(`{"enabled":true,"api_key":"sensitive","lapi_url":%q}`, lapi.URL), 200)
	f.call("PUT", "/engines/openappsec", `{"mode":"prevent","enabled":true}`, 200)
	if len(f.call("GET", "/engines", "", 200)) != 5 {
		t.Fatal("engine count")
	}
	f.call("DELETE", "/engines/crowdsec/decisions/unknown", "", 404)
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || !strings.Contains(string(b), "MoGate") {
			t.Error("unexpected test notification")
		}
		w.WriteHeader(204)
	}))
	defer webhook.Close()
	f.call("PUT", "/system/settings", fmt.Sprintf(`{"alert_webhook_url":%q,"alert_enabled":true}`, webhook.URL), 200)
	f.call("POST", "/system/settings/test-alert", "", 200)
	next := f.stream()
	event := f.call("POST", "/engines/openappsec/ingest", `{"client_ip":"192.0.2.1","site_id":"site-1","uri":"/demo","ml_score":0.9}`, 200)
	if e := next(); e.ID != event["id"] || e.Engine != "openappsec" {
		t.Fatal(e)
	}
	if got := f.call("GET", "/events/"+event["id"].(string), "", 200); got["engine"] != "openappsec" {
		t.Fatal(got)
	}
}

func TestEditablePolicyAndBlockPage(t *testing.T) {
	f := setup(t)
	f.call("PUT", "/system/settings", "null", 400)
	f.call("PUT", "/system/settings", `{"block_page_html":"<h1>example {{request_id}}</h1>"}`, 200)
	f.call("PUT", "/sites/site-1", `{"name":"renamed"}`, 200)
	cc := f.call("POST", "/rules/cc", `{"name":"test","window_seconds":1,"max_requests":15,"path_pattern":"/cc/*"}`, 200)
	f.call("PUT", "/rules/cc/"+cc["id"].(string), `{"max_requests":10}`, 200)
	rule := f.call("POST", "/rules/custom", `{"name":"rule","enabled":false,"conditions":[{"field":"uri","operator":"eq","value":"/page"}]}`, 200)
	f.probe("/page", 200)
	path := "/rules/custom/" + rule["id"].(string)
	f.call("PUT", path, `{"enabled":true}`, 200)
	resp, err := http.Get(f.url + "/page")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 403 || string(b) != "<h1>example "+resp.Header.Get("X-MoGate-Event-ID")+"</h1>" {
		t.Fatal(string(b), err)
	}
	f.call("PUT", path, `{"conditions":[{"field":"uri","operator":"regex","value":"["}]}`, 400)
	f.probe("/page", 403)
	f.call("DELETE", path, "", 200)
	f.probe("/page", 200)
	if err = f.s.pipeline.ReplaceDecisions([]model.Decision{{ID: "test", Value: "192.0.2.1", Type: "ban", Duration: "2m"}}); err != nil {
		t.Fatal(err)
	}
	f.call("DELETE", "/engines/crowdsec/decisions/test", "", 200)
	if len(f.s.pipeline.Decisions()) != 0 {
		t.Fatal("decision still present")
	}
}

func (f *fixture) openStream(ticket string) *http.Response {
	f.t.Helper()
	server := httptest.NewServer(f.s)
	f.t.Cleanup(server.Close)
	client := &http.Client{Timeout: 15 * time.Second}
	req, err := http.NewRequest("GET", server.URL+"/api/v1/events/stream", nil)
	if err != nil {
		f.t.Fatal(err)
	}
	if ticket != "" {
		req.URL.RawQuery = "ticket=" + ticket
	} else {
		req.Header.Set("Authorization", "Bearer "+f.token)
	}
	resp, err := client.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { resp.Body.Close() })
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" {
		f.t.Fatal(resp.Status)
	}
	return resp
}

func (f *fixture) stream() func() model.AttackSummary {
	f.t.Helper()
	ticket := f.call("POST", "/events/stream/ticket", "", 200)["ticket"].(string)
	resp := f.openStream(ticket)
	scanner := bufio.NewScanner(resp.Body)
	return func() model.AttackSummary {
		f.t.Helper()
		var e model.AttackSummary
		for scanner.Scan() {
			if scanner.Text() != "event: attack_event" {
				continue
			}
			if !scanner.Scan() {
				break
			}
			if err := json.Unmarshal([]byte(strings.TrimPrefix(scanner.Text(), "data: ")), &e); err != nil {
				f.t.Fatal(err)
			}
			return e
		}
		f.t.Fatalf("missing SSE attack event: %v", scanner.Err())
		return e
	}
}

func TestEngineCoreModes(t *testing.T) {
	f := setup(t)
	const coraza = "/rules/coraza/settings"
	const semantic = "/engines/semantic"
	const off = `{"enabled":false}`
	const on = `{"enabled":true}`
	checkStandalone := func() {
		t.Helper()
		engines := f.call("GET", "/engines", "", 200)
		crs := engines["coraza"].(map[string]any)
		sem := engines["semantic"].(map[string]any)
		if crs["enabled"] != false || crs["status"] != "disabled" || crs["rule_count"] != float64(0) ||
			sem["enabled"] != true || sem["status"] != "running" || f.s.pipeline.CorazaRuleCount() != 0 {
			t.Fatal(crs, sem)
		}
	}

	f.call("PUT", coraza, off, 200)
	checkStandalone()
	f.call("PUT", semantic, off, 400)
	checkStandalone()
	f.call("PUT", coraza, on, 200)
	if crs := f.call("GET", "/engines", "", 200)["coraza"].(map[string]any); crs["enabled"] != true || crs["status"] != "running" || f.s.pipeline.CorazaRuleCount() == 0 {
		t.Fatal(crs)
	}
	f.call("PUT", semantic, off, 200)
	f.call("PUT", coraza, off, 400)
}

func TestCorazaSelfTest(t *testing.T) {
	f := setup(t)
	next := f.stream()
	var forwarded atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		w.WriteHeader(200)
	}))
	defer origin.Close()
	f.call("PUT", "/sites/site-1", fmt.Sprintf(`{"upstream":%q}`, origin.URL), 200)
	status := func() map[string]any {
		return f.call("GET", "/engines", "", 200)["coraza"].(map[string]any)
	}
	before := status()
	if before["status"] != "running" || before["group_count"] != float64(10) || before["enabled_group_count"] != float64(10) || before["rule_count"].(float64) < 100 || !strings.Contains(before["version"].(string), "CRS v4") {
		t.Fatal(before)
	}
	const vectors = `{"site_id":"site-1","vectors":["sqli","xss","lfi","rce","scanner"]}`
	rows := f.call("POST", "/engines/test", vectors, 200)["results"].([]any)
	prefixes := []string{"942", "941", "930", "932", "913"}
	if len(rows) != len(prefixes) {
		t.Fatal(rows)
	}
	var scanner string
	for i, v := range rows {
		row := v.(map[string]any)
		if row["blocked"] != true || row["engine"] != "coraza" || row["status_code"] != float64(403) || !strings.HasPrefix(row["rule_id"].(string), prefixes[i]) {
			t.Fatal(row)
		}
		e := next()
		if e.Engine != "coraza" || e.RuleID != row["rule_id"] || e.RuleMsg == "" || e.Action != "blocked" || e.SiteID != "site-1" {
			t.Fatal(e)
		}
		detail := f.call("GET", "/events/"+e.ID, "", 200)
		if detail["matched_payload"] == "" || !strings.Contains(row["payload"].(string), detail["matched_payload"].(string)) || detail["rule_id"] != e.RuleID {
			t.Fatal(detail)
		}
		t.Logf("%s %s %s", e.AttackType, e.RuleID, e.RuleMsg)
		scanner = e.ID
	}
	if count := f.call("GET", "/events?engine=coraza", "", 200)["total"]; count != float64(5) {
		t.Fatal(count)
	}
	f.call("POST", "/events/"+scanner+"/whitelist", `{"scope":"rule_path"}`, 200)
	// Isolate the CRS group toggle from independent semantic SQL detection.
	f.call("PUT", "/engines/semantic", `{"sqli":false}`, 200)
	g := f.call("PUT", "/rules/coraza/groups/sqli", `{"enabled":false}`, 200)
	after := status()
	if after["enabled_group_count"] != float64(9) || after["rule_count"].(float64)+g["rule_count"].(float64) != before["rule_count"] {
		t.Fatal(after, g)
	}
	for _, mode := range []string{"protect", "observe", "maintenance", "bypass"} {
		f.call("PATCH", "/sites/site-1/mode", fmt.Sprintf(`{"mode":%q}`, mode), 200)
		rows := f.call("POST", "/engines/test", `{"site_id":"site-1","vectors":["scanner","sqli","xss"]}`, 200)["results"].([]any)
		for i, value := range rows {
			row := value.(map[string]any)
			want := (mode == "protect" || mode == "maintenance") && i == 2
			if row["blocked"] != want || !want && row["status_code"] != float64(204) {
				t.Fatal(mode, row)
			}
		}
	}
	if n := forwarded.Load(); n != 0 {
		t.Fatalf("%d exercises reached the origin", n)
	}
}

func TestFeedbackAndLogIngest(t *testing.T) {
	f := setup(t)
	dir := t.TempDir()
	path, alerts := filepath.Join(dir, "feedback.jsonl"), filepath.Join(dir, "agent.log")
	if err := os.WriteFile(alerts, nil, 0600); err != nil {
		t.Fatal(err)
	}
	f.call("POST", "/engines/openappsec/ingest", `{}`, 409)
	f.call("PUT", "/engines/crowdsec", fmt.Sprintf(`{"log_feedback_enabled":true,"log_file_path":%q}`, path), 200)
	f.call("PUT", "/engines/openappsec", fmt.Sprintf(`{"enabled":true,"mode":"detect","log_ingest_path":%q}`, alerts), 200)
	if state := f.call("GET", "/engines", "", 200)["openappsec"].(map[string]any)["status"]; state != "running" {
		t.Fatal(state)
	}
	next := f.stream()
	if r := f.call("POST", "/engines/openappsec/ingest", `{"client_ip":"192.0.2.2","confidence":0.1}`, 200); r["ignored"] != true {
		t.Fatal(r)
	}
	if err := os.WriteFile(alerts, []byte("{\"eventData\":{\"sourceIP\":\"192.0.2.3\",\"securityAction\":\"Prevent\",\"eventConfidence\":\"High\"}}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	e := next()
	if e.Engine != "openappsec" || e.Action != "observed" || e.ClientIP != "192.0.2.3" {
		t.Fatal(e)
	}
	f.call("GET", "/events/"+e.ID, "", 200)
	f.call("POST", "/engines/openappsec/ingest", `{"client_ip":"192.0.2.4","confidence":0.9}`, 200)
	f.call("POST", "/engines/test", `{"site_id":"site-1","vectors":["scanner"]}`, 200)
	f.call("POST", "/rules/cc", `{"name":"burst","path_pattern":"/limited","window_seconds":10,"max_requests":1}`, 200)
	f.probe("/limited", 200)
	f.probe("/limited", 403)
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		data, err := os.ReadFile(path)
		if err == nil && strings.Count(string(data), "\n") == 4 {
			want := []string{"openappsec", "openappsec", "coraza", "cc"}
			for i, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
				var item map[string]any
				if json.Unmarshal([]byte(line), &item) != nil || item["engine"] != want[i] || item["raw_request"] != nil || item["matched_payload"] != nil {
					t.Fatal(line)
				}
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(string(data), err)
		}
	}
}

func TestCrowdSecControlAndProxy(t *testing.T) {
	t.Setenv("MOGATE_CROWDSEC_MACHINE_ID", "")
	f := setup(t)
	var fail atomic.Bool
	lapi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "private-test-key" {
			t.Error("missing key")
			w.WriteHeader(401)
			return
		}
		switch r.Method + " " + r.URL.RequestURI() {
		case "GET /v1/decisions/stream?startup=true":
			io.WriteString(w, `{"new":[{"id":47,"scope":"Ip","value":"127.0.0.1","type":"captcha","duration":"5m"}]}`)
		case "DELETE /v1/decisions/47":
			if fail.Load() {
				w.WriteHeader(503)
				return
			}
			w.WriteHeader(204)
		default:
			t.Error(r.URL)
			w.WriteHeader(404)
		}
	}))
	defer lapi.Close()
	f.call("PATCH", "/sites/site-1/mode", `{"mode":"protect","engines":{"crowdsec":true}}`, 200)
	cfg := f.call("PUT", "/engines/crowdsec", fmt.Sprintf(`{"enabled":true,"lapi_url":%q,"api_key":"private-test-key","poll_interval_sec":60}`, lapi.URL), 200)
	if cfg["api_key"] != "" {
		t.Fatal("leaked API key")
	}
	get := func() map[string]any { return f.call("GET", "/engines", "", 200)["crowdsec"].(map[string]any) }
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		s := get()
		if s["status"] == "running" && s["last_sync"] != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(s)
		}
	}
	f.call("PUT", "/engines/crowdsec", `{"api_key":"","log_feedback_enabled":false}`, 200)
	f.call("PUT", "/engines/crowdsec", `{"lapi_url":"http://example.invalid"}`, 400)
	id := f.probe("/verify", 429)
	if e := f.call("GET", "/events/"+id, "", 200); e["action"] != "challenged" || e["rule_id"] != "47" || e["engine"] != "crowdsec" {
		t.Fatal(e)
	}
	fail.Store(true)
	f.call("DELETE", "/engines/crowdsec/decisions/47", "", 502)
	if s := get(); s["status"] != "degraded" || s["last_error"] == nil || len(f.s.pipeline.Decisions()) != 1 {
		t.Fatal(s)
	}
	fail.Store(false)
	f.call("DELETE", "/engines/crowdsec/decisions/47", "", 200)
	f.probe("/verify", 200)
}

func TestForcedPasswordChange(t *testing.T) {
	f := newFixture(t, "")
	initial := f.s.Store.InitialPassword
	login := f.call("POST", "/auth/login", fmt.Sprintf(`{"username":"admin","password":%q}`, initial), 200)
	f.token = login["token"].(string)
	if login["user"].(map[string]any)["must_change_password"] != true || f.call("GET", "/auth/me", "", 200)["must_change_password"] != true {
		t.Fatal("missing first-login flag")
	}
	expectError := func(method, path, body string, status int, message string) {
		t.Helper()
		req := httptest.NewRequest(method, "/api/v1"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+f.token)
		w := httptest.NewRecorder()
		f.s.ServeHTTP(w, req)
		if w.Code != status || !strings.Contains(w.Body.String(), message) {
			t.Fatalf("%s %s: unexpected status %d or message", method, path, w.Code)
		}
	}
	for _, route := range []string{"GET /sites", "HEAD /auth/me", "POST /auth/password", "GET /events/stream", "POST /events/stream/ticket", "POST /auth/2fa/setup", "PUT /system/settings"} {
		method, path, _ := strings.Cut(route, " ")
		expectError(method, path, "", 403, "首次登录必须先修改初始密码")
	}
	f.call("POST", "/auth/logout", "", 200)
	f.call("GET", "/auth/me", "", 401)
	f.token = f.call("POST", "/auth/login", fmt.Sprintf(`{"username":"admin","password":%q}`, initial), 200)["token"].(string)
	same := fmt.Sprintf(`{"old_password":%q,"new_password":%q}`, initial, initial)
	expectError("PUT", "/auth/password", same, 400, "新密码不能与当前密码相同")
	f.call("PUT", "/auth/password", `{"old_password":"wrong","new_password":"updated-password"}`, 401)
	f.call("GET", "/sites", "", 403)
	result := f.call("PUT", "/auth/password", fmt.Sprintf(`{"old_password":%q,"new_password":"updated-password"}`, initial), 200)
	if result["expires_at"] == nil || result["user"].(map[string]any)["must_change_password"] == true || result["token"] == f.token {
		t.Fatal("missing refreshed session")
	}
	f.call("GET", "/auth/me", "", 401)
	f.token = result["token"].(string)
	f.call("GET", "/sites", "", 200)
	if f.call("GET", "/auth/me", "", 200)["must_change_password"] == true {
		t.Fatal("change requirement persisted")
	}
}

func TestSemanticEngineReloadAndTelemetry(t *testing.T) {
	f := setup(t)
	const path = "/engines/semantic"
	const query = "/search?q=1+OR+TRUE"
	status := func() map[string]any { return f.call("GET", "/engines", "", 200)["semantic"].(map[string]any) }
	if got := status(); got["status"] != "running" || got["name"] != "墨关语义引擎" || got["version"] == "" {
		t.Fatal(got)
	}
	if !changesPolicy("PUT", path) || !authorized("admin", "PUT", path) || authorized("operator", "PUT", path) || authorized("auditor", "PUT", path) {
		t.Fatal("semantic policy permissions")
	}
	f.call("PUT", path, `{"enabled":false,"mode":"block"}`, 200)
	var cfg model.SemanticConfig
	if err := f.s.Store.Engine("semantic", &cfg); err != nil || cfg.Enabled || status()["status"] != "disabled" {
		t.Fatal(cfg, err)
	}
	f.probe(query, 200)
	f.call("PUT", path, `{"enabled":true,"threshold":101}`, 400)
	f.probe(query, 200)
	f.call("PUT", path, `{"enabled":true}`, 200)
	next := f.stream()
	id := f.probe(query, 403)
	if e := next(); e.ID != id || e.Engine != "semantic" || e.MLScore != .9 {
		t.Fatal(e)
	}
	if err := f.s.Store.Flush(); err != nil {
		t.Fatal(err)
	}
	if e, err := f.s.Store.Event(id); err != nil || e.Engine != "semantic" || e.MLScore != .9 {
		t.Fatal(e, err)
	}
	if got := status(); got["hits_24h"] != float64(1) {
		t.Fatal(got)
	}
	if count := f.call("GET", "/system/audit?action=engine.semantic.update", "", 200)["total"]; count != float64(3) {
		t.Fatal(count)
	}
}
