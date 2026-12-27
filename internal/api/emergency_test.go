package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"mogate/internal/model"
	"mogate/internal/storage"
)

func TestEmergencyRoundTripAcrossRestart(t *testing.T) {
	f := setup(t)
	dir := f.s.Store.DataDir()
	f.call("PUT", "/sites/site-1", `{"mode":"observe","engines":{"cc":false,"coraza":false,"crowdsec":true},
	"bot_challenge":{"enabled":false,"mode":"captcha","difficulty":19,"ttl_sec":4321},
	"waiting_room":{"max_concurrent":37,"custom_title":"保持原样"},
	"geo":{"enabled":true,"mode":"blacklist","countries":["JP","GB"],"action":"observe"}}`, 200)
	f.call("POST", "/rules/cc", `{"name":"ordinary","path_pattern":"/checkout","max_requests":7,"window_seconds":38,"key_type":"query","key_name":"user"}`, 200)
	before, err := f.s.Store.Site("site-1")
	if err != nil {
		t.Fatal(err)
	}
	originalRules, err := f.s.Store.CCRules()
	if err != nil {
		t.Fatal(err)
	}
	status := f.call("GET", "/emergency/status", "", 200)
	var expected map[string]any
	if err := json.Unmarshal([]byte(`{"active":false,"activated_at":"","activated_by":"","site_ids":[],"options":{"enable_challenge":true,"challenge_mode":"pow","tighten_cc":true,"cc_max_requests":20,"cc_window_seconds":10,"cn_only":false,"enable_waiting_room":false}}`), &expected); err != nil || !reflect.DeepEqual(status, expected) {
		t.Fatal(status, err)
	}
	messages := make(chan string, 2)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { b, _ := io.ReadAll(r.Body); messages <- string(b) }))
	defer hook.Close()
	f.call("PUT", "/system/settings", fmt.Sprintf(`{"alert_enabled":true,"alert_webhook_url":%q}`, hook.URL), 200)
	active := f.call("POST", "/emergency/enable", `{"site_ids":["site-1"],"cn_only":true,"enable_waiting_room":true,"cc_max_requests":1,"cc_window_seconds":60}`, 200)
	if _, err := time.Parse(time.RFC3339, active["activated_at"].(string)); err != nil || active["active"] != true || active["activated_by"] != "admin" || len(active) != 5 || !reflect.DeepEqual(active["site_ids"], []any{"site-1"}) {
		t.Fatal(active, err)
	}
	select {
	case msg := <-messages:
		if !strings.Contains(msg, "紧急防护") || !strings.Contains(msg, "admin") {
			t.Fatal(msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("missing emergency webhook")
	}
	got, err := f.s.Store.Site("site-1")
	if err != nil || got.Mode != "protect" || !got.Engines.CC || !got.Engines.Coraza || !got.Engines.CrowdSec ||
		!got.BotChallenge.Enabled || !got.BotChallenge.AlwaysOn || got.BotChallenge.Mode != "pow" || got.BotChallenge.Difficulty != 19 ||
		!got.WaitingRoom.Enabled || got.WaitingRoom.MaxConcurrent != 37 ||
		!reflect.DeepEqual(got.Geo, model.GeoRuleConfig{Enabled: true, Mode: "whitelist", Countries: []string{"CN"}, Action: "block"}) {
		t.Fatal(got, err)
	}
	rules, err := f.s.Store.CCRules()
	if err != nil || len(rules) != 2 || rules[0] != originalRules[0] || rules[1].SiteID != "site-1" || rules[1].MaxRequests != 1 || rules[1].WindowSeconds != 60 || !rules[1].Enabled {
		t.Fatal(rules, err)
	}
	if res, _ := f.visit("/ordinary", "", "", nil, 429); res.Header.Get("X-MoGate-Rule-ID") != "pow-always" {
		t.Fatal(res.Header)
	}
	if res, _ := f.visit("/ordinary", "", "", nil, 403); res.Header.Get("X-MoGate-Rule-ID") != rules[1].ID {
		t.Fatal(res.Header)
	}
	f.call("DELETE", "/sites/site-1", "", 400)
	f.call("POST", "/system/backup/import", `{"mode":"replace","backup":{}}`, 400)

	// Recreate the control plane with a fresh DB handle and fresh runtime.
	if err := f.s.proxy.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Store.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	token := f.token
	f = startFixture(t, db, f.port)
	f.token = token
	if persisted := f.call("GET", "/emergency/status", "", 200); !reflect.DeepEqual(persisted, active) {
		t.Fatal(persisted)
	}
	f.visit("/restart", "", "", nil, 429)
	req := httptest.NewRequest("POST", "/api/v1/emergency/enable", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	f.s.ServeHTTP(w, req)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "紧急防护已在运行中，请先恢复常态") {
		t.Fatal(w.Code, w.Body)
	}
	if inactive := f.call("POST", "/emergency/disable", "", 200); !reflect.DeepEqual(inactive, expected) {
		t.Fatal(inactive)
	}
	f.visit("/restart", "", "", nil, 200)
	after, err := db.Site("site-1")
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("site changed: %+v -> %+v: %v", before, after, err)
	}
	if restored, err := db.CCRules(); err != nil || !reflect.DeepEqual(restored, originalRules) {
		t.Fatal(restored, err)
	}
	for _, action := range []string{"emergency.enable", "emergency.disable"} {
		logs, err := db.AuditLogs(1, 10, action, "")
		if err != nil {
			t.Fatal(err)
		}
		success := 0
		for _, entry := range logs.Items {
			if entry.Status == "success" && entry.Username == "admin" {
				success++
			}
		}
		if success != 1 {
			t.Fatal(logs)
		}
	}
}

func TestEmergencyScopeAndRoles(t *testing.T) {
	f := setup(t)
	for _, role := range []string{"operator", "auditor"} {
		f.call("POST", "/system/users", fmt.Sprintf(`{"username":%q,"role":%q,"password":"test-password"}`, role, role), 200)
	}
	login := func(role string) {
		f.token = f.call("POST", "/auth/login", fmt.Sprintf(`{"username":%q,"password":"test-password"}`, role), 200)["token"].(string)
	}
	login("auditor")
	f.call("GET", "/emergency/status", "", 403)
	f.call("POST", "/emergency/enable", "{}", 403)
	f.call("POST", "/emergency/disable", "", 403)
	login("operator")
	f.call("GET", "/emergency/status", "", 200)
	f.call("PATCH", "/sites/site-1/mode", `{"mode":"bypass"}`, 200)
	for _, enabled := range []bool{true, false} {
		f.call("POST", "/sites", fmt.Sprintf(`{"name":"other","mode":"observe","domains":["other.test"],"upstream":"https://origin.example.com","listen_port":%d,"enabled":%t}`, freePort(t), enabled), 200)
	}
	for _, body := range []string{`{"site_id":"site-1"}`, `{"site_ids":["site-1","unknown"]}`, `{"site_ids":["site-1","site-1"]}`, `{"challenge_mode":"unsupported"}`, `{"cc_max_requests":0}`, `{"cc_window_seconds":-1}`} {
		f.call("POST", "/emergency/enable", body, 400)
	}
	before, err := f.s.Store.Sites()
	if err != nil || before[0].Mode != "bypass" {
		t.Fatal(before, err)
	}
	if rules, err := f.s.Store.CCRules(); err != nil || len(rules) != 0 {
		t.Fatal(rules, err)
	}
	active := f.call("POST", "/emergency/enable", `{"site_ids":[],"challenge_mode":"captcha","tighten_cc":false}`, 200)
	if !reflect.DeepEqual(active["site_ids"], []any{"site-1", before[1].ID}) || active["activated_by"] != "operator" {
		t.Fatal(active)
	}
	if sites, err := f.s.Store.Sites(); err != nil || sites[1].Mode != "protect" || !reflect.DeepEqual(sites[2], before[2]) {
		t.Fatal(sites, err)
	}
	if rules, err := f.s.Store.CCRules(); err != nil || len(rules) != 0 {
		t.Fatal(rules, err)
	}
	if res, _ := f.visit("/captcha", "", "", nil, 429); res.Header.Get("X-MoGate-Rule-ID") != "captcha-always" {
		t.Fatal(res.Header)
	}
	f.call("POST", "/emergency/disable", "", 200)
	f.call("POST", "/emergency/enable", `{"site_ids":["site-1"],"enable_challenge":false,"tighten_cc":false}`, 200)
	f.visit("/without-challenge", "", "", nil, 200)
	if site, err := f.s.Store.Site(before[1].ID); err != nil || site.Mode != "observe" {
		t.Fatal(site, err)
	}
	f.call("PUT", "/sites/site-1", `{"name":"keep my edit"}`, 200)
	f.call("POST", "/emergency/disable", "", 200)
	if site, err := f.s.Store.Site("site-1"); err != nil || site.Mode != "bypass" || site.Name != "keep my edit" {
		t.Fatal(site, err)
	}
}

func TestEmergencySQLiteFailureIsAtomic(t *testing.T) {
	f := setup(t)
	db, err := sql.Open("sqlite", filepath.Join(f.s.Store.DataDir(), "mogate.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	exec := func(q string) {
		t.Helper()
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE sites SET data=json_set(data,'$.mode','observe','$.bot_challenge',json('null'),'$.engines.extension',json('{"unknown":9007199254740993}'),'$.geo',json('null'))`)
	exec(`CREATE TRIGGER fail_enable BEFORE INSERT ON emergency_state BEGIN SELECT RAISE(ABORT,'fail enable'); END`)
	raw := func() string {
		var data string
		if err := db.QueryRow("SELECT data FROM sites").Scan(&data); err != nil {
			t.Fatal(err)
		}
		return data
	}
	original := raw()
	f.call("POST", "/emergency/enable", "{}", 500)
	if raw() != original || f.call("GET", "/emergency/status", "", 200)["active"] != false {
		t.Fatal("partial enable")
	}
	if rules, err := f.s.Store.CCRules(); err != nil || len(rules) != 0 {
		t.Fatal(rules, err)
	}
	f.visit("/rollback", "", "", nil, 200)
	exec("DROP TRIGGER fail_enable")
	f.call("POST", "/emergency/enable", `{"cn_only":true}`, 200)
	active := raw()
	exec(`CREATE TRIGGER fail_disable BEFORE DELETE ON emergency_state BEGIN SELECT RAISE(ABORT,'fail disable'); END`)
	f.call("POST", "/emergency/disable", "", 500)
	if raw() != active || f.call("GET", "/emergency/status", "", 200)["active"] != true {
		t.Fatal("partial disable")
	}
	if rules, err := f.s.Store.CCRules(); err != nil || len(rules) != 1 {
		t.Fatal(rules, err)
	}
	f.visit("/rollback", "", "", nil, 429)
	exec("DROP TRIGGER fail_disable")
	f.call("POST", "/emergency/disable", "", 200)
	if raw() != original {
		t.Fatal("raw SQLite fields were not restored")
	}
}

func TestEmergencyOverridesDisabledEnginesOnlyForTargets(t *testing.T) {
	f := setup(t)
	backup := f.call("GET", backupExportPath, "", 200)
	for _, engine := range []string{"cc", "coraza"} {
		backup["engines"].(map[string]any)[engine].(map[string]any)["enabled"] = false
	}
	f.restore(backup, "replace", 200)
	f.call("POST", "/rules/cc", `{"name":"existing","path_pattern":"/limit","max_requests":1,"window_seconds":60}`, 200)
	f.call("POST", "/emergency/enable", `{"site_ids":["site-1"],"enable_challenge":false,"tighten_cc":false}`, 200)
	for attempt := range 2 {
		if attempt == 1 {
			if err := f.s.Reload(); err != nil {
				t.Fatal(err)
			}
		}
		if f.s.pipeline.CorazaRuleCount() == 0 {
			t.Fatal("Coraza is still disabled")
		}
		site := model.Site{ID: "unselected", Mode: "protect", Engines: model.Engines{CC: true, Coraza: true}}
		for range 2 {
			req := httptest.NewRequest("GET", "/limit", nil)
			if v := f.s.pipeline.Inspect(site, req, "127.0.0.1"); v.Action != "" {
				t.Fatal("other site affected", v)
			}
		}
	}
	f.visit("/limit", "", "", nil, 200)
	f.visit("/limit", "", "", nil, 403)
	f.call("POST", "/emergency/disable", "", 200)
	f.visit("/limit", "", "", nil, 200)
	if f.s.pipeline.CorazaRuleCount() != 0 {
		t.Fatal("global Coraza setting changed")
	}
}

func TestEmergencyConcurrentEnable(t *testing.T) {
	f := setup(t)
	const workers = 6
	results := make(chan int, workers)
	start := make(chan struct{})
	for range workers {
		go func() {
			req := httptest.NewRequest("POST", "/api/v1/emergency/enable", strings.NewReader("{}"))
			req.Header.Set("Authorization", "Bearer "+f.token)
			w := httptest.NewRecorder()
			<-start
			f.s.ServeHTTP(w, req)
			results <- w.Code
		}()
	}
	close(start)
	counts := map[int]int{}
	for range workers {
		counts[<-results]++
	}
	if counts[200] != 1 || counts[400] != workers-1 {
		t.Fatal(counts)
	}
	if rules, err := f.s.Store.CCRules(); err != nil || len(rules) != 1 {
		t.Fatal(rules, err)
	}
	f.call("POST", "/emergency/disable", "", 200)
	if rules, err := f.s.Store.CCRules(); err != nil || len(rules) != 0 {
		t.Fatal(rules, err)
	}
}
