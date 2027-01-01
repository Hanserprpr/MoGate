package engine

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"mogate/internal/model"
)

func TestPreferenceCookieReview(t *testing.T) {
	p, site := reviewPipeline(t, true)
	encoded := url.QueryEscape(`{"favorites":"[1,2]"}`)
	cookie := "prefs=" + encoded
	check := func(name string, target model.Site, method, path, header string, change func(*http.Request), allow bool) model.Verdict {
		t.Helper()
		r := reviewRequest(method, path, "", "")
		r.Header.Del("Sec-Fetch-Site")
		r.Header.Del("Sec-Fetch-Mode")
		r.Header.Set("Accept", "text/html")
		if header != "" {
			r.Header.Set("Cookie", header)
		}
		if change != nil {
			change(r)
		}
		v := p.Inspect(target, r, "192.0.2.41")
		if allow && v.Action != "" || !allow && (v.Action != "block" || v.StatusCode != 403) {
			t.Errorf("%s: allow=%v got %q rule=%s", name, allow, v.Action, v.RuleID)
		}
		if r.RequestURI != path || r.Header.Get("Cookie") != header {
			t.Errorf("%s: changed forwarded request", name)
		}
		if header != "" && v.RuleID == "942550" && v.MatchedPayload != "[redacted]" {
			t.Errorf("%s: missing redaction", name)
		}
		return v
	}
	corazaOnly := site
	corazaOnly.Engines.Semantic = false
	for _, tc := range []struct{ label, header, path, detail string }{
		{"array", cookie, "/", "Cookie 值（引号内的方括号）"},
		{"object", "settings=" + url.QueryEscape(`{"filters":"{}"}`), "/", "Cookie 值（引号内的花括号）"},
		{"cookie name", encoded + "=light", "/", "Cookie 名称（引号内的方括号）"},
		{"function", "prefs=json_extract%28private%29", "/", "Cookie 值（JSON_EXTRACT 调用）"},
		{"query", "", "/?prefs=" + encoded, "查询参数值（引号内的方括号）"},
	} {
		v := check(tc.label, corazaOnly, "GET", tc.path, tc.header, nil, false)
		if v.RuleID != "942550" || v.RuleMsg != "JSON-Based SQL Injection · "+tc.detail {
			t.Errorf("%s: wrong diagnostic for rule %s", tc.label, v.RuleID)
		}
	}
	check("array", site, "GET", "/", cookie, nil, true)
	check("other cookie", site, "GET", "/", "lang=zh; "+cookie, nil, true)
	check("empty object", site, "GET", "/", "settings="+url.QueryEscape(`{"filters":"{}"}`), nil, true)
	check("empty list", site, "GET", "/", "view="+url.QueryEscape(`{"selected":"[]"}`), nil, true)
	for label, value := range map[string]string{
		"malformed list":     `{"items":"[1,]"}`,
		"leading zero":       `{"items":"[01]"}`,
		"arbitrary text":     `{"items":"[note]"}`,
		"whitespace":         `{"items":"[1, 2]"}`,
		"extra property":     `{"items":"[1]","theme":"dark"}`,
		"duplicate property": `{"items":"[1]","items":"[2]"}`,
		"another expression": `{"items":"[1]"}json_extract(x)`,
		"truncated evidence": `{"items":"[` + strings.Repeat("1,", 64) + `2]"}`,
	} {
		check(label, site, "GET", "/", "prefs="+url.QueryEscape(value), nil, false)
	}
	for label, header := range map[string]string{
		"name":           encoded + "=light",
		"duplicate":      cookie + "; prefs=other",
		"case collision": "Prefs=other; " + cookie,
		"second hit":     cookie + "; other=" + encoded,
		"sensitive":      "session=" + encoded,
		"another rule":   cookie + "; directory=%2Ftmp%2Fexample",
		"noncanonical":   strings.Replace(cookie, "%7B", "%7b", 1),
	} {
		check(label, site, "GET", "/", header, nil, false)
	}
	check("query match", site, "GET", "/?prefs="+encoded, "", nil, false)
	check("query present", site, "GET", "/?q=test", cookie, nil, false)
	check("different path", site, "GET", "/api/items", cookie, nil, false)
	check("post", site, "POST", "/", cookie, nil, false)
	check("body", site, "GET", "/", cookie, func(r *http.Request) {
		r.Body = io.NopCloser(strings.NewReader("a=1"))
		r.ContentLength = 3
		r.Header.Set("Content-Length", "3")
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}, false)
	check("function", site, "GET", "/", "prefs=json_extract%28private%29", nil, false)
	strict := site
	strict.CRSOverride.ParanoiaLevel = 2
	check("higher paranoia", strict, "GET", "/", cookie, nil, false)
	check("duplicate header", site, "GET", "/", cookie, func(r *http.Request) { r.Header.Add("Cookie", "a=b") }, false)
	check("method override", site, "GET", "/", cookie, func(r *http.Request) { r.Header.Set("X-HTTP-Method-Override", "POST") }, false)
	check("independent signal", site, "GET", "/", cookie, func(r *http.Request) { r.Header.Set("X-Note", "<script>sample</script>") }, false)
	sem := model.DefaultSemanticConfig()
	sem.VerifyCorazaFP = false
	if err := p.Reload(model.Policy{Sites: []model.Site{site}, Semantic: sem, Coraza: model.CorazaConfig{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5}}); err != nil {
		t.Fatal(err)
	}
	check("review disabled", site, "GET", "/", cookie, nil, false)
}
