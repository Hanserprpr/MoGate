package engine

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"mogate/internal/model"
)

func TestDiscourseGoogleCallback(t *testing.T) {
	p := New()
	defer p.Close()
	site := model.Site{ID: "forum", Enabled: true, Mode: "protect", TLSEnabled: true,
		Engines:     model.Engines{Coraza: true, Semantic: true},
		CRSOverride: model.CRSOverride{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5, BodyLimitKiB: 2048}}
	policy := model.Policy{Sites: []model.Site{site}, Presets: []model.Preset{{ID: model.DiscoursePreset, Enabled: true, SiteID: site.ID}},
		Semantic: model.DefaultSemanticConfig(), Coraza: model.CorazaConfig{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5}, Patches: model.DefaultPatches()}
	reload := func() {
		t.Helper()
		if err := p.Reload(policy); err != nil {
			t.Fatal(err)
		}
	}
	reload()
	const path = "/auth/google_oauth2/callback"
	const profile = "https://www.googleapis.com/auth/userinfo.profile"
	const scope = "email profile " + profile + " https://www.googleapis.com/auth/userinfo.email openid"
	// Synthetic callback only. Do not put a real authorization code in tests.
	query := func(key, value string) string {
		q := url.Values{"state": {strings.Repeat("abcd", 12)},
			"iss":      {"https://accounts.google.com"},
			"code":     {"4/" + strings.Repeat("FakeTest", 8)},
			"scope":    {scope},
			"authuser": {"0"},
			"prompt":   {"consent"}}
		if key != "" {
			if value == "" {
				q.Del(key)
			} else {
				q.Set(key, value)
			}
		}
		return q.Encode()
	}
	base := query("", "")
	check := func(name string, target model.Site, method, route, raw string, modify func(*http.Request), allow bool) {
		t.Helper()
		uri := route + "?" + raw
		r := reviewRequest(method, uri, "", "")
		r.Header.Set("Accept", "text/html")
		r.Header.Set("Sec-Fetch-Site", "cross-site")
		r.Header.Set("Sec-Fetch-Mode", "navigate")
		if modify != nil {
			modify(r)
		}
		v := p.Inspect(target, r, "192.0.2.31")
		if allow && v.Action != "" || !allow && (v.Action != "block" || v.StatusCode != 403) {
			t.Errorf("%s: allow=%v action=%q rule=%s", name, allow, v.Action, v.RuleID)
		}
		if name == "coraza only" && (v.RuleID != "930120" || v.RuleMsg != "OS File Access Attempt · 查询参数值" || v.MatchedPayload != "[redacted]") {
			t.Error("expected a redacted 930120 query finding")
		}
		if r.RequestURI != uri || r.URL.RawQuery != raw {
			t.Errorf("%s: callback changed", name)
		}
	}
	rawSite := site
	rawSite.Engines.Semantic = false
	check("coraza only", rawSite, "GET", path, base, nil, false)
	check("encoded", site, "GET", path, base, nil, true)
	check("literal URLs", site, "GET", path, strings.NewReplacer("%3A", ":", "%2F", "/").Replace(base), nil, true)
	check("alternate order", site, "GET", path, strings.ReplaceAll(query("scope", "openid "+profile), "+", "%20"), nil, true)
	check("ordinary scope", site, "GET", path, query("scope", "email profile openid"), nil, true)
	for name, raw := range map[string]string{
		"missing openid":          query("scope", profile),
		"noncanonical provider":   query("scope", "openid https:/www.googleapis.com/auth/userinfo.profile"),
		"duplicate code":          base + "&code=x",
		"unexpected prompt":       query("prompt", "example"),
		"invalid account":         query("authuser", "test"),
		"unrelated path argument": query("scope", "openid "+profile+"/other"),
		"non-scope hit":           query("scope", "openid") + "&file=.profile",
		"missing state":           query("state", ""),
		"missing code":            query("code", ""),
		"missing issuer":          query("iss", ""),
		"other issuer":            query("iss", "https://accounts.google.com.example.org"),
		"invalid code":            query("code", "not-a-code"),
		"unknown field":           query("return_to", "/"),
		"other provider":          query("scope", "openid https://example.org/userinfo.profile"),
		"extra file":              query("scope", scope+" /tmp/example"),
		"suffix":                  query("scope", scope+" other"),
		"file instead of URL":     query("scope", "openid .profile"),
		"duplicate token":         query("scope", scope+" "+profile),
		"duplicate key":           base + "&scope=openid",
		"case collision":          base + "&Scope=openid",
		"encoded name":            strings.Replace(base, "scope=", "%73cope=", 1),
		"another argument":        query("authuser", "/tmp/example"),
		"other rule":              query("prompt", "<script>sample</script>"),
	} {
		check(name, site, "GET", path, raw, nil, false)
	}
	check("different path", site, "GET", path+"/other", base, nil, false)
	check("head", site, "HEAD", path, base, nil, false)
	check("post", site, "POST", path, base, nil, false)
	check("method override", site, "GET", path, base, func(r *http.Request) { r.Header.Set("X-HTTP-Method-Override", "POST") }, false)
	check("other cookie hit", site, "GET", path, base, func(r *http.Request) { r.Header.Set("Cookie", "pref=%2Ftmp%2Ffile") }, false)
	check("header signal", site, "GET", path, base, func(r *http.Request) { r.Header.Set("X-Note", "<script>sample</script>") }, false)
	other := site
	other.ID = "other"
	check("different site", other, "GET", path, base, nil, false)
	policy.Presets[0].Enabled = false
	reload()
	check("preset disabled", site, "GET", path, base, nil, false)
	policy.Presets[0].Enabled = true
	policy.Semantic.VerifyCorazaFP = false
	reload()
	check("review disabled", site, "GET", path, base, nil, false)
}
