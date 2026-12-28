package api

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func (f *fixture) visit(path, ip, body string, pass *http.Cookie, want int) (*http.Response, string) {
	f.t.Helper()
	method := "GET"
	if body != "" {
		method = "POST"
	}
	r, err := http.NewRequest(method, f.url+path, strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	if ip != "" {
		r.Header.Set("X-Forwarded-For", "114.114.114.114, "+ip+", ::1")
	}
	if pass != nil {
		r.AddCookie(pass)
	}
	res, err := (&http.Client{Timeout: 4 * time.Second}).Do(r)
	if err != nil {
		f.t.Fatal(err)
	}
	defer res.Body.Close()
	buf, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != want {
		f.t.Fatalf("%s: got %d want %d (%v) %.200s", path, res.StatusCode, want, err, buf)
	}
	return res, string(buf)
}

func TestGeoAndResolvedIPIntegration(t *testing.T) {
	f := setup(t)
	defaults := f.call("GET", "/system/settings", "", 200)
	if defaults["real_ip_mode"] != "direct" || defaults["real_ip_header"] != "X-Forwarded-For" || len(defaults["trusted_proxies"].([]any)) != 2 {
		t.Fatal(defaults)
	}
	for ip, code := range map[string]string{"1.1.1.1": "AU", "8.8.8.8": "US", "114.114.114.114": "CN", "127.0.0.1": "LOCAL", "202.12.27.33": "JP"} {
		v := f.call("GET", "/geo/lookup?ip="+ip, "", 200)
		if v["ip"] != ip || v["country"] != code || v["country_name"] == "" {
			t.Fatal(v)
		}
	}
	f.call("GET", "/geo/lookup?ip=invalid", "", 400)
	f.call("PUT", "/system/settings", `{"real_ip_mode":"xff","trusted_proxies":["bad"]}`, 400)
	f.call("PUT", "/rules/geo", `{"enabled":true,"countries":["US"],"action":"block"}`, 200)
	f.visit("/", "8.8.8.8", "", nil, 200) // direct mode ignores all XFF
	f.call("PUT", "/system/settings", `{"real_ip_mode":"xff"}`, 200)
	res, _ := f.visit("/", "8.8.8.8", "", nil, 403)
	event := f.call("GET", "/events/"+res.Header.Get("X-MoGate-Event-ID"), "", 200)
	if event["country"] != "US" || event["client_ip"] != "8.8.8.8" || event["engine"] != "geo" {
		t.Fatal(event)
	}
	overview := f.call("GET", "/dashboard/overview", "", 200)
	if dist := overview["geo_distribution"].([]any); len(dist) != 1 || dist[0].(map[string]any)["name"] != "美国" {
		t.Fatal(dist)
	}
	f.call("PUT", "/sites/site-1", `{"geo":{"enabled":true,"mode":"whitelist","countries":["US"]}}`, 200)
	f.visit("/", "8.8.8.8", "", nil, 200)
	f.visit("/", "1.1.1.1", "", nil, 403)
	f.visit("/", "", "", nil, 200)
	f.call("PUT", "/sites/site-1", `{"geo":{"enabled":false}}`, 200)
	f.visit("/", "8.8.8.8", "", nil, 403)
	f.call("POST", "/rules/ip", `{"list_type":"whitelist","site_id":"missing","ip_cidr":"8.8.8.8"}`, 400)
	f.call("POST", "/rules/ip", `{"list_type":"whitelist","site_id":"site-1","ip_cidr":"8.8.8.8"}`, 200)
	f.visit("/", "8.8.8.8", "", nil, 200)
	f.call("PUT", "/rules/geo", `{"countries":["AU"],"action":"observe"}`, 200)
	f.visit("/", "1.1.1.1", "", nil, 200)
	f.call("POST", "/rules/custom", `{"name":"block even if observed","conditions":[{"field":"ip","operator":"eq","value":"1.1.1.1"}]}`, 200)
	res, _ = f.visit("/", "1.1.1.1", "", nil, 403)
	if res.Header.Get("X-MoGate-Engine") != "custom" {
		t.Fatal(res.Header)
	}
}

func TestChallengeDataPlane(t *testing.T) {
	f := setup(t)
	const ip = "8.8.8.8"
	f.call("PUT", "/system/settings", `{"real_ip_mode":"xff"}`, 200)
	f.call("PUT", "/sites/site-1", `{"bot_challenge":{"enabled":true,"always_on":true,"difficulty":12,"ttl_sec":120}}`, 200)
	res, page := f.visit("/shop", ip, "", nil, 429)
	match := regexp.MustCompile(`const token = "([^"]+)"`).FindStringSubmatch(page)
	if len(match) != 2 || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("no challenge")
	}
	token := match[1]
	nonce := 0
	for ; nonce < 1<<20; nonce++ {
		sum := sha256.Sum256([]byte(token + ":" + strconv.Itoa(nonce)))
		if sum[0] == 0 && sum[1] < 16 {
			break
		}
	}
	proof := fmt.Sprintf(`{"token":%q,"nonce":%d}`, token, nonce)
	const path = "/__mogate_pow/verify"
	f.visit(path, ip, "{", nil, 400)
	f.visit(path, "1.1.1.1", proof, nil, 403)
	verified, body := f.visit(path, ip, proof, nil, 200)
	if len(verified.Cookies()) != 1 || body != `{"ok":true}` {
		t.Fatal(body)
	}
	pass := verified.Cookies()[0]
	if !pass.HttpOnly || pass.MaxAge != 120 {
		t.Fatal("incorrect pass lifetime")
	}
	_, body = f.visit("/shop", ip, "", pass, 200)
	if strings.Contains(body, "Cookie") {
		t.Fatal("proof leaked to application")
	}
	f.visit("/shop", "1.1.1.1", "", pass, 429)
	f.call("PUT", "/sites/site-1", `{"bot_challenge":{"enabled":false,"always_on":false}}`, 200)
	f.call("PUT", "/rules/geo", `{"enabled":true,"countries":["US"],"action":"challenge"}`, 200)
	f.visit("/shop", ip, "", nil, 429)
	f.visit("/shop", ip, "", pass, 200)
	f.call("PUT", "/rules/geo", `{"enabled":false}`, 200)
	f.call("POST", "/rules/custom", `{"name":"shop","action":"challenge","conditions":[{"field":"uri","operator":"eq","value":"/shop"}]}`, 200)
	f.visit("/shop", ip, "", nil, 429)
	f.visit("/shop", ip, "", pass, 200)
	f.call("POST", "/rules/cc", `{"name":"cc","action":"challenge","path_pattern":"/rate","max_requests":1,"window_seconds":30}`, 200)
	f.visit("/rate", ip, "", nil, 200)
	f.visit("/rate", ip, "", nil, 429)
	f.visit("/rate", "1.1.1.1", "", nil, 200)
	f.visit("/rate", ip, "", pass, 200)
	f.call("POST", "/rules/ip", `{"confirm_permanent":true,"list_type":"blacklist","ip_cidr":"8.8.8.8"}`, 200)
	f.visit("/shop", ip, "", pass, 403)
}

func TestDLPPreviewAndSiteValidation(t *testing.T) {
	f := setup(t)
	const path = "/sites/site-1/dlp-preview"
	v := f.call("POST", path, `{"sample_text":"13812345678 a@domain.com sk-01234567890123456789","dlp":{"detect_email":true,"action":"block"}}`, 200)
	if v["hit_count"] != float64(3) || len(v["matched_types"].([]any)) != 3 || v["masked_text"] != "138****5678 a***@domain.com [REDACTED]" {
		t.Fatal(v)
	}
	f.call("POST", path, `{}`, 400)
	f.call("POST", "/sites/no-such-site/dlp-preview", `{"sample_text":"abc"}`, 404)
	for _, body := range []string{
		`{"bot_challenge":{"difficulty":0}}`, `{"bot_challenge":{"difficulty":23}}`, `{"bot_challenge":{"ttl_sec":-1}}`,
		`{"crs_override":{"paranoia_level":0}}`, `{"crs_override":{"disabled_groups":["nonexistent"]}}`,
		`{"geo":{"mode":"invalid"}}`, `{"dlp":{"action":"invalid"}}`, `{"health_check":{"timeout_sec":0}}`,
	} {
		f.call("PUT", "/sites/site-1", body, 400)
	}
}

func TestSiteUpstreamStatsAndLegacyEdit(t *testing.T) {
	f := setup(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/health" {
			w.WriteHeader(502)
			return
		}
		if r.URL.Path == "/health" {
			w.WriteHeader(503)
			return
		}
		io.WriteString(w, "legacy")
	}))
	defer up.Close()
	data, _ := json.Marshal(map[string]any{
		"upstreams":    []map[string]string{{"url": up.URL}},
		"routes":       []map[string]any{{"path": "/api/", "upstreams": []map[string]string{{"url": up.URL + "/api/"}}}},
		"health_check": map[string]any{"enabled": true, "path": "/health"},
	})
	if site := f.call("PUT", "/sites/site-1", string(data), 200); site["upstream"] != up.URL {
		t.Fatal(site)
	}
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(time.Millisecond * 10) {
		site := f.call("GET", "/sites", "", 200)["items"].([]any)[0].(map[string]any)
		node := site["upstreams"].([]any)[0].(map[string]any)
		route := site["routes"].([]any)[0].(map[string]any)
		pathNode := route["upstreams"].([]any)[0].(map[string]any)
		if node["healthy"] == false && node["latency_ms"].(float64) > 0 && strings.Contains(node["last_error"].(string), "503") &&
			pathNode["healthy"] == false && strings.Contains(pathNode["last_error"].(string), "502") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(node, pathNode)
		}
	}
	site := f.call("PUT", "/sites/site-1", fmt.Sprintf(`{"upstream":%q,"health_check":{"enabled":false}}`, up.URL+"/v2"), 200)
	if site["upstreams"].([]any)[0].(map[string]any)["url"] != up.URL+"/v2" {
		t.Fatal(site)
	}
	f.probe("/", 200)
}

func TestSiteBodyLimitAPI(t *testing.T) {
	f := setup(t)
	site := f.call("PUT", "/sites/site-1", `{"crs_override":{"enabled":true,"body_limit_kib":65536,"non_file_limit_kib":65536}}`, 200)
	crs := site["crs_override"].(map[string]any)
	if crs["body_limit_kib"] != float64(65536) || crs["non_file_limit_kib"] != float64(65536) {
		t.Fatal(crs)
	}
	kept := f.call("PUT", "/sites/site-1", `{"crs_override":{"anomaly_threshold":6}}`, 200)["crs_override"].(map[string]any)
	if kept["body_limit_kib"] != float64(65536) || kept["non_file_limit_kib"] != float64(65536) {
		t.Fatal(kept)
	}
	f.call("PUT", "/sites/site-1", `{"crs_override":{"body_limit_kib":0,"non_file_limit_kib":0}}`, 200)
	reset := f.call("PUT", "/sites/site-1", `{"crs_override":{"anomaly_threshold":5}}`, 200)["crs_override"].(map[string]any)
	for _, key := range []string{"body_limit_kib", "non_file_limit_kib"} {
		if value, ok := reset[key]; ok && value != float64(0) {
			t.Fatal(reset)
		}
	}
	for _, body := range []string{`{"crs_override":{"body_limit_kib":-1}}`, `{"crs_override":{"non_file_limit_kib":65537}}`, `{"crs_override":{"body_limit_kib":512,"non_file_limit_kib":513}}`} {
		f.call("PUT", "/sites/site-1", body, 400)
	}
}
