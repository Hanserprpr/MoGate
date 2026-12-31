package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"mogate/internal/model"
	"mogate/internal/proxy"
)

func TestFleetCumulativeEventCounts(t *testing.T) {
	edge, master := setup(t), setup(t)
	peer := joinPeer(master, "edge")
	var batch model.FleetEventsRequest
	edge.s.OnEvent = func(e model.AttackEvent) { batch.Events = append(batch.Events, e) }
	for _, id := range []string{"sample-a", "sample-b", "sample-c", "sample-d"} {
		edge.s.Record("site-1", true, time.Millisecond)
		edge.s.Telemetry.Publish(model.AttackEvent{ID: id, Timestamp: time.Now().UTC(), SiteID: "site-1", ClientIP: "192.0.2.2", Country: "CN", Engine: "custom", AttackType: "example", Action: "blocked", RuleID: "sample", URI: "/example"})
	}
	batch.Events = append(batch.Events, batch.Events[1], batch.Events[3])
	fleetCall[map[string]int](master, peer, "POST", "/fleet/events", batch, 200)
	for label, f := range map[string]*fixture{"edge": edge, "master": master} {
		if err := f.s.Store.Flush(); err != nil {
			t.Fatal(err)
		}
		page, err := f.s.Store.Events(model.EventFilter{})
		if err != nil || len(page.Items) != 1 {
			t.Fatalf("page=%v, err=%v", page.Total, err)
		}
		overview, err := f.s.Store.Overview(time.Now().Add(-time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s lines=%d repeats=%d engine=%v country=%v", label, page.Total, page.Items[0].RepeatCount, overview.EngineBreakdown, overview.GeoDistribution)
		if len(overview.EngineBreakdown) != 1 || overview.EngineBreakdown[0].Count != 4 || len(overview.GeoDistribution) != 1 || overview.GeoDistribution[0].Count != 4 {
			t.Errorf("%s: summary count mismatch", label)
		}
		if page.Items[0].RepeatCount != 4 {
			t.Errorf("%s: expected 4 hits, got %d", label, page.Items[0].RepeatCount)
		}
	}
}

func TestFleetLegacySamples(t *testing.T) {
	master := setup(t)
	peer := joinPeer(master, "edge")
	e := model.AttackEvent{SiteID: "sample", ClientIP: "192.0.2.2", Engine: "custom", RuleID: "sample", Action: "blocked"}
	fleetCall[map[string]int](master, peer, "POST", "/fleet/events", model.FleetEventsRequest{Events: []model.AttackEvent{e, e}}, 200)
	if err := master.s.Store.Flush(); err != nil {
		t.Fatal(err)
	}
	page, err := master.s.Store.Events(model.EventFilter{})
	if err != nil || len(page.Items) != 1 || page.Items[0].ID == "" || page.Items[0].RepeatCount != 2 {
		t.Fatalf("legacy samples: %+v, err=%v", page.Items, err)
	}
}

func TestEventSearchAndLegacyPrivacy(t *testing.T) {
	f := setup(t)
	for i, id := range []string{"a", "b", "c"} {
		e := model.AttackEvent{ID: id, Timestamp: time.Now().Add(time.Duration(i-3) * time.Minute), Engine: "custom", SiteID: "sample", Country: "CN", Method: "POST", URI: "/one?debug=yes", StatusCode: 403, RuleID: "42", JA3Hash: "abc", JA4: "def", LatencyMS: 1.5, Headers: map[string]string{"X-Origin-Verify": "sensitive"}, RawRequest: "GET / HTTP/1.1\r\nX-Origin-Verify: sensitive\r\n\r\n"}
		if i == 2 {
			e.Country = "US"
			e.URI = "/one/more"
		}
		if !f.s.Store.Enqueue(e) {
			t.Fatal("queue full")
		}
	}
	result := f.call("GET", "/events?engine=coraza,custom&country=cn&method=POST&status=403&path=/one&rule_id=42&ja3_hash=abc&ja4=def&min_latency_ms=1.5&order=asc&page_size=1", "", 200)
	if result["total"] != float64(2) || result["items"].([]any)[0].(map[string]any)["id"] != "a" {
		t.Fatal(result)
	}
	cut := int(result["watermark"].(float64))
	late := model.AttackEvent{ID: "late", Timestamp: time.Now().Add(-time.Hour), Engine: "custom", Country: "CN"}
	if !f.s.Store.Enqueue(late) {
		t.Fatal("queue full")
	}
	for path, expected := range map[string]int{
		fmt.Sprintf("country=CN&after=%d", cut): 1,
		fmt.Sprintf("country=US&after=%d", cut): 0,
		fmt.Sprintf("through=%d", cut):          3,
	} {
		if f.call("GET", "/events?"+path, "", 200)["total"] != float64(expected) {
			t.Fatal(path)
		}
	}
	for _, filter := range []string{"country=JP", "method=GET", "status=500", "path=/on", "rule_id=4", "ja3_hash=ab", "ja4=de", "min_latency_ms=2", "engine=cc,challenge"} {
		if f.call("GET", "/events?"+filter, "", 200)["total"] != float64(0) {
			t.Fatal(filter)
		}
	}
	for _, filter := range []string{"status=12", "min_latency_ms=NaN", "order=up"} {
		f.call("GET", "/events?"+filter, "", 400)
	}
	e := f.call("GET", "/events/a", "", 200)
	if e["headers"].(map[string]any)["X-Origin-Verify"] != "[redacted]" || e["raw_request"] != "GET / HTTP/1.1\r\nX-Origin-Verify: [redacted]\r\n\r\n" {
		t.Fatal("legacy header visible")
	}
}

func TestHeaderDiagnosticEvent(t *testing.T) {
	for _, tc := range []struct{ rule, cookie, want string }{
		{"921140", "pref=private%0Avalue", "请求头 Cookie 的值含换行（LF）"},
		{"930120", "private_name=private%2Ftmp%2Fvalue", "Cookie 值"},
		{"930120", "private.config.ini=private", "Cookie 名称"},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			checkCookieEvent(t, tc.rule, tc.cookie, tc.want)
		})
	}
}

func checkCookieEvent(t *testing.T, rule, cookie, want string) {
	t.Helper()
	f := setup(t)
	next := f.stream()
	req, err := http.NewRequest("POST", f.url+"/message-bus/example/poll?dlp=t", strings.NewReader("last_id=1"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie)
	req.Header.Set("Referer", "https://example.org/private")
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatal(resp.StatusCode)
	}
	e := next()
	if e.ID != resp.Header.Get("X-MoGate-Event-ID") || e.RuleID != rule ||
		!strings.HasSuffix(e.RuleMsg, want) || strings.Contains(fmt.Sprint(e), "private") {
		t.Fatalf("unexpected event for rule %s", e.RuleID)
	}
	detail := f.call("GET", "/events/"+e.ID, "", 200)
	if detail["rule_msg"] != e.RuleMsg || detail["matched_payload"] != "[redacted]" || strings.Contains(fmt.Sprint(detail), "private") {
		t.Fatal("event detail lost diagnostics or exposed a private header")
	}
}

func TestBodyLimitDiagnosticEvent(t *testing.T) {
	f := setup(t)
	next := f.stream()
	req, err := http.NewRequest("POST", f.url+"/uploads.json", strings.NewReader(strings.Repeat("private!", 1<<17)+"x"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "multipart/form-data; boundary=sample")
	req.Header.Set("Expect", "100-continue")
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 413 || resp.Header.Get("X-MoGate-Event-ID") == "" {
		t.Fatal(resp.StatusCode, resp.Header)
	}
	e := next()
	if e.ID != resp.Header.Get("X-MoGate-Event-ID") || e.RuleID != "request-body" ||
		!strings.Contains(e.RuleMsg, "请求体总量超限 · Content-Length 声明 1048577 字节") ||
		!strings.Contains(e.RuleMsg, "总量上限 1 MiB") || !strings.Contains(e.RuleMsg, "非文件上限 128 KiB") {
		t.Fatalf("missing 413 diagnostics for %s: %s", e.RuleID, e.RuleMsg)
	}
	detail := f.call("GET", "/events/"+e.ID, "", 200)
	if detail["rule_msg"] != e.RuleMsg || detail["request_body"] != "" || strings.Contains(fmt.Sprint(detail), "private!") {
		t.Fatal("event detail lost diagnostics or exposed upload data")
	}
}

func TestHTTPAccessEventLink(t *testing.T) {
	f := setup(t)
	f.call("PUT", "/sites/site-1", `{"web":{"access_log":{}}}`, 200)
	f.call("POST", "/rules/custom", `{"name":"test","site_id":"site-1","conditions":[{"field":"uri","operator":"prefix","value":"/repeat"}]}`, 200)
	id := f.probe("/repeat?a=1", 403)
	f.probe("/repeat?a=2", 403)
	f.probe("/ordinary", 200)
	path := "/sites/site-1/access-logs?method=GET&event_id=" + id
	items := f.call("GET", path, "", 200)["items"].([]any)
	if len(items) != 2 || items[0].(map[string]any)["event_id"] != id {
		t.Fatal(items)
	}
	f.call("GET", path+"&cursor=bad", "", 400)
	f.call("GET", path+"&start=invalid", "", 400)
}

func TestRemoteWindowPropagation(t *testing.T) {
	f := setup(t)
	peer := joinPeer(f, "remote")
	id := f.call("POST", "/sites", fmt.Sprintf(`{"name":"remote","domains":["remote.test"],"node_id":%q,"enabled":false,"listen_port":18888,"upstream":"http://127.0.0.1:9001"}`, peer.NodeID), 200)["id"].(string)
	path := "/sites/" + id + "/access-logs?method=GET&country=CN&start=2026-01-01T00:00:00Z"
	f.call("GET", path, "", 200)
	f.call("GET", path+"&event_id=example", "", 200)
	queries := heartbeat(f, peer, model.FleetHeartbeatRequest{RuntimeCapable: true}).RuntimeQueries
	if len(queries) != 2 {
		t.Fatal(queries)
	}
	for _, q := range queries {
		if q.Country != "CN" || q.Method != "GET" || q.Start == 0 {
			t.Fatal(q)
		}
		page := &proxy.AccessPage{Windowed: q.EventID == "", Items: []proxy.AccessEntry{{URI: "/path?private=1", UserAgent: "private"}}}
		fleetCall[any](f, peer, "POST", "/fleet/runtime", runtimeReport{ID: q.ID, SiteID: id, Revision: 1, Logs: page}, 200)
	}
	if result := f.call("GET", path, "", 200); strings.Contains(fmt.Sprint(result), "private") || result["items"] == nil {
		t.Fatal(result)
	}
	if result := f.call("GET", path+"&event_id=example", "", 200); result["items"] != nil || result["remote"].(map[string]any)["state"] != "unsupported" {
		t.Fatal(result)
	}
}

func TestAuditRangeAndUsername(t *testing.T) {
	f := setup(t)
	for _, params := range []string{"username=missing", "start=2200-01-01T00:00:00Z", "end=2001-01-01T00:00:00Z"} {
		if result := f.call("GET", "/system/audit?"+params, "", 200); result["total"] != float64(0) {
			t.Fatal(params, result)
		}
	}
	if f.call("GET", "/system/audit?username=admin", "", 200)["total"].(float64) < 1 {
		t.Fatal("expected login")
	}
	f.call("GET", "/system/audit?start=2026-01-01T00:00:00Z&end=2025-01-01T00:00:00Z", "", 400)
}
