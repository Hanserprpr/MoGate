package coraza

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

func TestHeaderDiagnostics(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	for _, tc := range []struct{ name, value, want string }{
		{"Cookie", "pref=private%0Atext", "请求头 Cookie 的值含换行（LF）"},
		{"Referer", "https://example.org/?q=private%0d", "请求头 Referer 的值含回车（CR）"},
		{"X-CSRF-Token", "private%0D%0Atext", "请求头 X-Csrf-Token 的值含回车（CR）和换行（LF）"},
		{"X-Note", "private%0a", "请求头 X-Note 的值含换行（LF）"},
		{"X-private%0A", "text", "请求头名称含换行（LF）"},
		{"Cookie", "pref=normal", ""},
	} {
		r := httptest.NewRequest("POST", "/message-bus/abc/poll?dlp=t", strings.NewReader("last_id=1"))
		r.Header.Set("User-Agent", "Mozilla/5.0")
		r.Header.Set("Accept", "*/*")
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set(tc.name, tc.value)
		v := a.Detect(site, r, client, nil)
		if tc.want == "" {
			if v.Action != "" {
				t.Errorf("ordinary poll blocked by %s", v.RuleID)
			}
			continue
		}
		if v.RuleID != "921140" || v.StatusCode != 403 || v.Action != "block" || v.MatchedPayload != "[redacted]" ||
			v.RuleMsg != "HTTP Header Injection Attack via headers · "+tc.want {
			t.Errorf("%s: %s %q, redacted=%v", tc.name, v.RuleID, v.RuleMsg, v.MatchedPayload == "[redacted]")
		}
	}
}

func TestConditionalDiagnostics(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	for _, tc := range []struct{ body, query, want string }{
		{`{"answers":{"12":["int pass(int score) { if (score >= 60) return 1; return 0; }"]}}`, "", "JSON 参数值（IF 比较）"},
		{`{"private_token":"int pass(int score) { if (score >= 60) return 1; return 0; }"}`, "", "JSON 参数值（IF 比较）"},
		{`{}`, "private=Example%3A%20if%28score%3E60%29%20return%20true", "查询参数值（IF 比较）"},
		{`{"private":"int pass(int score) { if(score>60) return 1; return 0; }"}`, "json.private=normal", "参数值（IF 比较）"},
	} {
		r := documentRequest("application/json", tc.body)
		r.URL.Path, r.URL.RawQuery = "/api/attempts/example/submit", tc.query
		r.RequestURI = r.URL.RequestURI()
		v := a.Detect(site, r, client, nil)
		if v.RuleID != "942230" || v.StatusCode != 403 || v.Action != "block" ||
			v.RuleMsg != "Detects conditional SQL injection attempts · "+tc.want ||
			strings.Contains(tc.body, "private_token") && v.MatchedPayload != "[redacted]" {
			t.Errorf("%s: got %s %q, redacted=%v", tc.want, v.RuleID, v.RuleMsg, v.MatchedPayload == "[redacted]")
		}
	}
}

func TestConditionalLabelsDoNotEchoCaptures(t *testing.T) {
	for _, tc := range []struct {
		source     variables.RuleVariable
		part, want string
	}{
		{variables.RequestCookies, " iF(private>", "Cookie 值（IF 比较）"},
		{variables.RequestCookiesNames, "(case when private then", "Cookie 名称（CASE WHEN）"},
		{variables.XML, "SELECT private HAVING count(", "XML 内容（SELECT HAVING）"},
		{variables.ArgsNames, ") LIKE (", "参数名（LIKE 比较）"},
		{variables.Args, "", "参数值"},
	} {
		d := payloadData{source: tc.source, key: "private", value: tc.part + "private",
			capture: "Matched Data: " + tc.part + " found within private"}
		if got := matchDetails(nil, 942230, []types.MatchData{d}); got != " · "+tc.want {
			t.Errorf("got %q for %s", got, tc.want)
		}
	}
}

func TestMatchDetailsBounded(t *testing.T) {
	var matches []types.MatchData
	for _, key := range []string{"Cookie", "Cookie", "X-Unsafe\nprivate", strings.Repeat("private", 16), "Referer", "Authorization", "X-More"} {
		matches = append(matches, payloadData{source: variables.RequestHeaders, key: key, value: "private\n"})
	}
	got := matchDetails(nil, 921140, matches)
	if strings.ContainsAny(got, "\r\n") || strings.Contains(got, "private") || strings.Count(got, "Cookie") != 1 || !strings.HasSuffix(got, "、…") {
		t.Errorf("unexpected diagnostics %q", got)
	}
}

func TestLFISourceDiagnostics(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	for _, tc := range []struct{ label, cookie, query, body, want string }{
		{"cookie value", "private_name=sample%2Ftmp%2Fprivate", "", "", "Cookie 值"},
		{"cookie name", "private.config.ini=sample", "", "", "Cookie 名称"},
		{"query", "", "?private=%2Ftmp%2Fexample", "", "查询参数值"},
		{"form", "", "", "private=%2Ftmp%2Fexample", "请求体参数值"},
		{"ambiguous", "", "?private=safe", "private=%2Ftmp%2Fexample", "参数值"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/reports"+tc.query, strings.NewReader(tc.body))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("User-Agent", "Mozilla/5.0")
			r.Header.Set("Accept", "*/*")
			if tc.cookie != "" {
				r.Header.Set("Cookie", tc.cookie)
			}
			v := a.Detect(site, r, client, nil)
			if v.RuleID != "930120" || v.StatusCode != 403 || v.RuleMsg != "OS File Access Attempt · "+tc.want ||
				tc.cookie != "" && v.MatchedPayload != "[redacted]" {
				t.Errorf("rule=%s message OK=%v redacted=%v", v.RuleID, v.RuleMsg == "OS File Access Attempt · "+tc.want, v.MatchedPayload == "[redacted]")
			}
		})
	}
}
