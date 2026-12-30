package api

import (
	"context"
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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestAttackAlertThrottle(t *testing.T) {
	var count atomic.Int32
	started := make(chan struct{}, 32)
	release := make(chan struct{})
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		started <- struct{}{}
		<-release
	}))
	defer hook.Close()
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var alerts attackAlerts
	cfg := model.Settings{AlertWebhookURL: hook.URL, AlertEnabled: true, AlertOnAttack: true, AlertMinIntervalSec: 1}
	alerts.configure(cfg)
	event := model.AttackEvent{SiteID: "one", AttackType: "A", Action: "blocked"}
	var burst sync.WaitGroup
	for range 100 {
		burst.Go(func() { alerts.publish(event) })
	}
	done := make(chan struct{})
	go func() {
		burst.Wait()
		other := event
		other.SiteID = "two"
		alerts.publish(other)
		other = event
		other.AttackType = "B"
		alerts.publish(other)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("webhook stalled the publisher")
	}
	for range 3 {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("missing independent site/type notification")
		}
	}
	unblock()
	waitForAlerts(t, &alerts)
	if n := count.Load(); n != 3 {
		t.Fatalf("got %d alerts, want one per site and type", n)
	}
	// Real delivery time, not a producer-supplied timestamp, controls throttling.
	time.Sleep(time.Second)
	alerts.publish(event)
	waitForAlerts(t, &alerts)
	if n := count.Load(); n != 4 {
		t.Fatalf("expected another alert after the interval, got %d total", n)
	}
}

func waitForAlerts(t *testing.T, alerts *attackAlerts) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		alerts.mu.Lock()
		pending := alerts.inFlight
		alerts.mu.Unlock()
		if pending == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d pending alerts", pending)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestAttackAlertIntegration(t *testing.T) {
	f := setup(t)
	var messages []string
	var mu sync.Mutex
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		messages = append(messages, string(body))
		mu.Unlock()
	}))
	defer hook.Close()
	f.call("POST", "/rules/custom", `{"name":"alert","site_id":"site-1","conditions":[{"field":"uri","operator":"prefix","value":"/__mogate_selftest__"}]}`, 200)
	f.call("PUT", "/system/settings", fmt.Sprintf(`{"alert_webhook_type":"generic","alert_webhook_url":%q,"alert_enabled":true}`, hook.URL), 200)
	f.probe("/__mogate_selftest__?opt_in=false", 403)
	f.call("PUT", "/system/settings", `{"alert_on_attack":true}`, 200)
	f.call("POST", "/engines/test", `{"site_id":"site-1","vectors":["sqli"]}`, 200)
	f.call("PATCH", "/sites/site-1/mode", `{"mode":"observe"}`, 200)
	f.probe("/__mogate_selftest__?test=true", 200)
	f.call("PATCH", "/sites/site-1/mode", `{"mode":"protect"}`, 200)
	eventID := f.probe("/__mogate_selftest__?private=hide-this-query", 403)
	if err := f.s.Reload(); err != nil {
		t.Fatal(err)
	}
	f.probe("/__mogate_selftest__?test=duplicate", 403)
	f.call("PUT", "/system/settings", `{"alert_enabled":false}`, 200)
	f.s.Publish(model.AttackEvent{Action: "blocked", SiteID: "other", AttackType: "disabled"})
	waitForAlerts(t, &f.s.alerts)
	mu.Lock()
	defer mu.Unlock()
	if len(messages) != 1 || !strings.Contains(messages[0], eventID) || !strings.Contains(messages[0], "site-1") ||
		!strings.Contains(messages[0], "Custom") || strings.Contains(messages[0], "hide-this-query") {
		t.Fatalf("unexpected attack alerts: %v", messages)
	}
}

func TestAttackAlertTriggers(t *testing.T) {
	messages := make(chan string, 16)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct{ Message string }
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
		}
		messages <- payload.Message
	}))
	defer hook.Close()
	var a attackAlerts
	cfg := model.Settings{
		AlertEnabled: true, AlertWebhookURL: hook.URL, AlertOnAttack: true,
		AlertAttackTypes: []string{"SQLi"}, AlertBurstThreshold: 3, AlertBurstWindowSec: 30,
	}
	a.configure(cfg)
	publish := func(e model.AttackEvent, want string) {
		t.Helper()
		a.publish(e)
		waitForAlerts(t, &a)
		select {
		case msg := <-messages:
			if want == "" || !strings.Contains(msg, want) {
				t.Fatalf("unexpected alert %q, wanted %q", msg, want)
			}
		default:
			if want != "" {
				t.Fatalf("missing alert containing %q", want)
			}
		}
	}
	event := model.AttackEvent{SiteID: "a", AttackType: "XSS", Action: "blocked"}
	for range 3 {
		publish(event, "")
	}
	event.AttackType = "sqli"
	publish(event, "")
	publish(event, "")
	other := event
	other.SiteID = "b"
	publish(other, "")
	publish(event, "3 次攻击")
	key := alertKey{"a", "sqli"}
	if a.states[key].count != 0 {
		t.Fatal("burst counter not reset after delivery")
	}
	for range 3 {
		publish(event, "")
	}
	// Expire the window and throttle independently of producer timestamps.
	a.states[key].windowStart = time.Now().Add(-31 * time.Second)
	a.states[key].lastSent = time.Now().Add(-61 * time.Second)
	publish(event, "")
	publish(event, "")
	publish(event, "3 次攻击")

	cfg.AlertOnAttack, cfg.AlertOnVibeBan = false, true
	a.configure(cfg)
	publish(event, "")
	event.RuleID, event.AttackType = "vibe-adaptive-ban", "XSS"
	publish(event, "Vibe Guard 自动封禁")
	event.RuleID, event.Engine, event.AttackType = "vibe-debug", "vibeguard", "bot"
	a.configure(cfg)
	publish(event, "")
	event.SiteID = "b"
	publish(event, "")
	cfg.AlertOnAttack, cfg.AlertBurstThreshold, cfg.AlertAttackTypes = true, 1, nil
	a.configure(cfg)
	publish(event, "已拦截攻击")
	publish(event, "")
	event.RuleID = "vibe-adaptive-ban"
	publish(event, "Vibe Guard 自动封禁")
}

func TestAlertBurstStateBound(t *testing.T) {
	var a attackAlerts
	a.configure(model.Settings{AlertEnabled: true, AlertOnAttack: true, AlertWebhookURL: "http://localhost", AlertBurstThreshold: 3})
	for i := range 4096 {
		a.publish(model.AttackEvent{Action: "blocked", AttackType: fmt.Sprint(i)})
	}
	if len(a.states) != 4096 {
		t.Fatalf("got %d tracked keys", len(a.states))
	}
	// A full table must reclaim expired counters even before the next sweep,
	// then prefer the oldest unsent burst over an active throttle.
	a.nextSweep = time.Now().Add(time.Hour)
	expired, oldest, sent := alertKey{"", "1"}, alertKey{"", "2"}, alertKey{"", "3"}
	a.states[expired].windowStart = time.Now().Add(-time.Hour)
	a.states[oldest].windowStart = time.Now().Add(-10 * time.Second)
	a.states[sent].lastSent = time.Now()
	a.states[sent].windowStart = time.Now().Add(-20 * time.Second)
	a.publish(model.AttackEvent{Action: "blocked", AttackType: "first"})
	if a.states[expired] != nil || a.states[oldest] == nil || a.states[alertKey{"", "first"}] == nil {
		t.Fatal("did not reclaim the expired counter first")
	}
	a.publish(model.AttackEvent{Action: "blocked", AttackType: "second"})
	if a.states[oldest] != nil || a.states[sent] == nil || a.states[alertKey{"", "second"}] == nil || len(a.states) != 4096 {
		t.Fatal("did not replace only the oldest pending counter")
	}
	for _, state := range a.states {
		state.windowStart = time.Now().Add(-time.Hour)
		state.lastSent = time.Time{}
	}
	a.nextSweep = time.Time{}
	a.publish(model.AttackEvent{Action: "blocked", AttackType: "new"})
	if len(a.states) != 1 {
		t.Fatal("stale counters were not evicted")
	}
}

func TestAlertSettingsValidation(t *testing.T) {
	f := setup(t)
	const path = "/system/settings"
	for _, body := range []string{
		`{"alert_burst_threshold":10001}`, `{"alert_burst_window_sec":86401}`,
		`{"alert_attack_types":[""]}`, `{"alert_attack_types":[" SQLi"]}`, `{"alert_attack_types":["a\nb"]}`,
		`{"alert_attack_types":["` + strings.Repeat("界", 65) + `"]}`,
		`{"alert_attack_types":[` + strings.Repeat(`"a",`, 32) + `"b"]}`,
	} {
		f.call("PUT", path, body, 400)
	}
	f.call("PUT", path, fmt.Sprintf(`{"alert_burst_threshold":10000,"alert_burst_window_sec":86400,"alert_attack_types":[%q]}`, strings.Repeat("界", 64)), 200)
	v := f.call("PUT", path, `{"alert_burst_threshold":0,"alert_burst_window_sec":-1}`, 200)
	if v["alert_burst_threshold"] != float64(1) || v["alert_burst_window_sec"] != float64(60) {
		t.Fatal("missing default burst settings")
	}
}

func TestDLPCoverageStatsAndPreviewBounds(t *testing.T) {
	f := setup(t)
	for kb, status := range map[int]int{-1: 400, 0: 200, 63: 400, 64: 200, 10240: 200, 10241: 400} {
		f.call("POST", "/sites/site-1/dlp-preview", fmt.Sprintf(`{"sample_text":"test","dlp":{"max_body_kb":%d}}`, kb), status)
	}
	f.call("PUT", "/sites/site-1", `{"dlp":{"enabled":true,"action":"mask","detect_phone":true,"errors_only":false}}`, 200)
	f.probe("/contact?phone=13812345678", 200)
	stats := f.call("GET", "/system/dlp/stats", "", 200)
	for field, want := range map[string]int{"inspected": 1, "masked": 1, "blocked": 0, "truncated": 0, "skipped_encoding": 0, "strict_blocked": 0} {
		if stats[field] != float64(want) {
			t.Fatalf("unexpected DLP stats: %v", stats)
		}
	}
	f.token = ""
	f.call("GET", "/system/dlp/stats", "", 401)
}

func TestWebhookFormats(t *testing.T) {
	const message = "MoGate test"
	for kind, want := range map[string]string{
		"generic":  `{"message":"MoGate test"}`,
		"telegram": `{"text":"MoGate test"}`,
		"feishu":   `{"content":{"text":"MoGate test"},"msg_type":"text"}`,
		"dingtalk": `{"msgtype":"text","text":{"content":"MoGate test"}}`,
		"wecom":    `{"msgtype":"text","text":{"content":"MoGate test"}}`,
	} {
		t.Run(kind, func(t *testing.T) {
			hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				if r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" || !json.Valid(body) || string(body) != want {
					t.Errorf("unexpected webhook %s %v %s", r.Method, r.Header, body)
				}
			}))
			defer hook.Close()
			if err := sendWebhook(context.Background(), model.Settings{AlertWebhookURL: hook.URL, AlertWebhookType: kind}, message); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func testAlertCertificate(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}))
}

func TestAlertRedisTLSSettings(t *testing.T) {
	f := setup(t)
	const path = "/system/settings"
	cert, key := testAlertCertificate(t)
	for _, addr := range []string{"localhost:6379", "redis://[::1]:6379", "rediss://localhost:6380"} {
		f.call("PUT", path, fmt.Sprintf(`{"cluster":{"redis_addr":%q}}`, addr), 200)
	}
	for _, fields := range []string{
		`"redis_addr":"https://redis:6379"`, `"redis_addr":"redis://redis"`, `"redis_addr":"redis://user@redis:6379"`,
		`"tls_ca_cert":"bad"`, `"tls_client_key":"bad"`, fmt.Sprintf(`"tls_client_cert":%q`, cert),
		fmt.Sprintf(`"tls_client_cert":%q,"tls_client_key":"bad"`, cert),
	} {
		f.call("PUT", path, `{"cluster":{`+fields+`}}`, 400)
	}
	check := func(data map[string]any, want string) {
		t.Helper()
		c := data["cluster"].(map[string]any)
		if c["tls_client_key"] != nil || c["tls_client_key_set"] != (want != "") {
			t.Fatal("incorrect TLS client key redaction")
		}
		stored, err := f.s.Store.Settings()
		if err != nil || stored.Cluster.TLSClientKey != want || stored.Cluster.TLSClientKeySet != (want != "") {
			t.Fatalf("unexpected stored TLS client key, err %v", err)
		}
	}
	body := fmt.Sprintf(`{"cluster":{"tls_client_cert":%q,"tls_client_key":%q}}`, cert, key)
	check(f.call("PUT", path, body, 200), key)
	check(f.call("GET", path, "", 200), key)
	check(f.call("PUT", path, `{"cluster":{"redis_db":1}}`, 200), key)
	check(f.call("PUT", path, `{"cluster":{"tls_client_key":""}}`, 200), key)
	f.call("PUT", path, `{"cluster":{"redis_addr":"rediss://new:6380"}}`, 400)
	f.call("PUT", path, fmt.Sprintf(`{"cluster":{"tls_client_cert":%q}}`, cert+"\n"), 400)
	check(f.call("GET", path, "", 200), key)
	check(f.call("PUT", path, `{"clear_redis_tls_key":true}`, 200), "")
}

func TestAlertCertificateOptOut(t *testing.T) {
	f := setup(t)
	cert, key := testAlertCertificate(t)
	site := f.call("PUT", "/sites/site-1", fmt.Sprintf(`{"tls_enabled":true,"cert_pem":%q,"key_pem":%q}`, cert, key), 200)
	if site["cert_expiring_soon"] != true {
		t.Fatal("expected expiring certificate")
	}
	var count atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { count.Add(1) }))
	defer hook.Close()
	const path = "/system/settings"
	f.call("PUT", path, fmt.Sprintf(`{"alert_enabled":true,"alert_webhook_url":%q,"alert_on_cert_expiry":false}`, hook.URL), 200)
	if v := f.call("PUT", path, `{"alert_webhook_type":"wecom"}`, 200); v["alert_on_cert_expiry"] != false {
		t.Fatal("omitted alert_on_cert_expiry lost the opt-out")
	}
	f.s.checkCertificates()
	if count.Load() != 0 {
		t.Fatal("certificate alert sent despite opt-out")
	}
	f.call("PUT", path, `{"alert_on_cert_expiry":true}`, 200)
	f.s.checkCertificates()
	for deadline := time.Now().Add(3 * time.Second); count.Load() == 0 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	if count.Load() != 1 {
		t.Fatal("expected one notification after re-enabling")
	}
}

func TestAlertFilterKeepsMatchingVirtualPatches(t *testing.T) {
	for _, tc := range []struct {
		name, engine, kind string
		want               bool
	}{
		{"WAF", "coraza", "VirtualPatch", true},
		{"waf", "coraza", "Exposure", true},
		{"exposure", "coraza", "Exposure", true},
		{"WAF", "vibeguard", "Exposure", false},
		{"WAF", "coraza", "SQLi", false},
	} {
		if got := alertMatches(tc.name, model.AttackEvent{Engine: tc.engine, AttackType: tc.kind}); got != tc.want {
			t.Errorf("%+v: got %v", tc, got)
		}
	}
}
