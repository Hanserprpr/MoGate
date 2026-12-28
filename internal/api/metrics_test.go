package api

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestPrometheusScrape(t *testing.T) {
	f := setup(t)
	scrape := func(auth string, want int) string {
		t.Helper()
		r := httptest.NewRequest("GET", "/metrics", nil)
		r.Header.Set("Authorization", auth)
		w := httptest.NewRecorder()
		f.s.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("got %d, want %d", w.Code, want)
		}
		if want == 200 && !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain; version=0.0.4") {
			t.Fatal(w.Header())
		}
		return w.Body.String()
	}
	scrape("", 404)
	f.call("PUT", "/system/settings", `{"prometheus_enabled":true,"prometheus_token":"s3cret"}`, 200)
	scrape("", 401)
	scrape("Bearer wrong", 401)
	f.s.Record("site-1", true, time.Millisecond)
	f.s.Publish(model.AttackEvent{Engine: "example", Action: "blocked", AttackType: "a\"\nb"})
	f.call("POST", "/rules/ip", `{"confirm_permanent":true,"ip_cidr":"192.0.2.42","list_type":"blacklist"}`, 200)
	body := scrape("Bearer s3cret", 200)
	for _, line := range []string{"requests_total 1", `blocked_total{engine="example",attack_type="a\"\nb"} 1`, "active_bans 1", "sites_total 1", "process_rss_bytes ", "goroutines ", "uptime_seconds "} {
		if !strings.Contains(body, "mogate_"+line) {
			t.Fatalf("missing %s in %s", line, body)
		}
	}
	f.call("PUT", "/system/settings", `{"clear_prometheus_token":true}`, 200)
	if !strings.Contains(scrape("", 200), "requests_total 1") {
		t.Fatal("counter reset on reload")
	}
	f.call("PUT", "/system/settings", `{"prometheus_enabled":false}`, 200)
	scrape("", 404)
	if _, counters := f.s.Hub.Counters(); counters != nil {
		t.Fatal("metrics retained when disabled")
	}
}
