package api

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBotMonitorAPI(t *testing.T) {
	f := setup(t)
	const path = "/sites/site-1"
	const logs = "/events?site_id=site-1&engine=botmonitor&action=observed"
	for _, bad := range []string{`"mode":"block"`, `"prefixes":[]`, `"prefixes":["/a*"]`, `"resources":129`, `"window_sec":0`, `"key_type":"header"`, `"exclude_paths":["bad"]`} {
		f.call("PUT", path, `{"bot_monitor":{`+bad+`}}`, 400)
	}
	cfg := f.call("PUT", path, `{"name":"monitor-test"}`, 200)["bot_monitor"].(map[string]any)
	if cfg["mode"] != "off" {
		t.Fatal(cfg)
	}
	f.call("PUT", path, `{"bot_monitor":{"mode":"observe","resources":2,"prefixes":["/books/","/courses/"]}}`, 200)
	cfg = f.call("PUT", path, `{"name":"new name"}`, 200)["bot_monitor"].(map[string]any)
	if cfg["mode"] != "observe" || cfg["resources"] != float64(2) {
		t.Fatal(cfg)
	}
	f.s.Store.SetAggregateWindow(60)
	for _, p := range []string{"/books/", "/courses/"} {
		f.probe(p+"a?key=private", 200)
		f.probe(p+"b?key=private", 200)
	}
	page := f.call("GET", logs, "", 200)
	if page["total"] != float64(2) {
		t.Fatal(page)
	}
	for _, row := range page["items"].([]any) {
		id := row.(map[string]any)["id"].(string)
		e := f.call("GET", "/events/"+id, "", 200)
		data, _ := json.Marshal(e)
		if strings.Contains(string(data), "private") || e["raw_request"] != "" || e["status_code"] != float64(200) || e["ml_score"] != 0.35 {
			t.Fatal(e)
		}
		f.call("POST", "/events/"+id+"/whitelist", `{"scope":"path"}`, 400)
		f.call("POST", "/events/"+id+"/ban-ip", `{"duration_seconds":60}`, 400)
	}
	f.call("PUT", path, `{"bot_monitor":{"mode":"off"}}`, 200)
	for _, p := range []string{"/books/1", "/books/2", "/books/3"} {
		f.probe(p, 200)
	}
	if f.call("GET", logs, "", 200)["total"] != float64(2) {
		t.Fatal("off still collecting")
	}
}
