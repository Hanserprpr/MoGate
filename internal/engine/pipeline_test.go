package engine

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestOrderAndFailedReload(t *testing.T) {
	p := New()
	defer p.Close()
	const ip = "192.0.2.1"
	site := model.Site{ID: "site", Engines: model.Engines{CC: true, CrowdSec: true}}
	cfg := model.Policy{
		CC:          model.CCConfig{Enabled: true},
		CrowdSec:    model.CrowdSecConfig{Enabled: true, LAPIURL: "http://localhost", PollIntervalSec: 5},
		CCRules:     []model.CCRule{{ID: "cc", Enabled: true, PathPattern: "/*", MaxRequests: 1, WindowSeconds: 60, BanSeconds: 20, Action: "block"}},
		CustomRules: []model.CustomRule{{ID: "custom", Enabled: true, Logic: "AND", Action: "block", Conditions: []model.Condition{{Field: "method", Operator: "eq", Value: "GET"}}}},
		IPRules:     []model.IPRule{{ID: "deny", ListType: "blacklist", IPCIDR: ip}, {ID: "allow", ListType: "whitelist", IPCIDR: "192.0.2.0/24"}},
	}
	if err := p.ReplaceDecisions([]model.Decision{{ID: "bad", Type: "ban", Value: ip, Duration: "5s", CreatedAt: time.Now().Add(-time.Hour)}, {ID: "decision", Type: "ban", Value: ip, Duration: "10m"}}); err != nil {
		t.Fatal(err)
	}
	if ds := p.Decisions(); len(ds) != 1 || ds[0].ID != "decision" {
		t.Fatalf("decisions: %+v", ds)
	}
	reload := func() {
		t.Helper()
		if err := p.Reload(cfg); err != nil {
			t.Fatal(err)
		}
	}
	check := func(rule string) {
		t.Helper()
		v := p.Inspect(site, httptest.NewRequest("GET", "/login", nil), ip)
		if v.RuleID != rule {
			t.Fatalf("want %s, got %+v", rule, v)
		}
	}
	reload()
	check("allow")
	cfg.IPRules = cfg.IPRules[:1]
	reload()
	check("deny")
	cfg.IPRules = nil
	reload()
	check("decision")
	ok, err := p.DeleteDecision(t.Context(), "decision")
	if !ok || err != nil {
		t.Fatal("first delete", ok, err)
	}
	if ok, err = p.DeleteDecision(t.Context(), "decision"); ok || err != nil {
		t.Fatal("delete decision")
	}
	check("custom")
	reload() // updating unrelated config should not reset an existing window
	check("cc")
	cfg.CCRules[0].MaxRequests = -1
	if p.Reload(cfg) == nil {
		t.Fatal("accepted bad policy")
	}
	check("cc")
	site.Mode = "bypass"
	check("")
}

func TestScopedExceptions(t *testing.T) {
	p := New()
	defer p.Close()
	ip := "192.0.2.1"
	cfg := model.Policy{
		IPRules: []model.IPRule{{ID: "single", IPCIDR: ip, ListType: "blacklist"}, {ID: "range", IPCIDR: "192.0.2.0/24", ListType: "blacklist"}},
		CustomRules: []model.CustomRule{{ID: "whitelist-1", SiteID: "site", Enabled: true, Action: "allow", Logic: "AND", Conditions: []model.Condition{
			{Field: "uri", Operator: "eq", Value: "/login"},
			{Field: "rule_id", Operator: "eq", Value: "single"},
		}}},
	}
	check := func(site, path, want string) {
		t.Helper()
		if err := p.Reload(cfg); err != nil {
			t.Fatal(err)
		}
		v := p.Inspect(model.Site{ID: site}, httptest.NewRequest("GET", path, nil), ip)
		if v.RuleID != want {
			t.Fatalf("want %s, got %+v", want, v)
		}
	}
	check("site", "/login", "range")
	check("site", "/login/other", "single")
	check("other", "/login", "single")
	cfg.IPRules = cfg.IPRules[:1]
	check("site", "/login?q=1", "")
	cfg.CustomRules[0].Conditions = cfg.CustomRules[0].Conditions[:1]
	check("site", "/login", "")
	cfg.CustomRules[0].ID = "ordinary-allow"
	check("site", "/login", "single")
}

func TestCustomRuleBodyReplayAndValidation(t *testing.T) {
	p := New()
	defer p.Close()
	rule := model.CustomRule{ID: "id", Enabled: true, Action: "observe", Logic: "AND", Conditions: []model.Condition{
		{Field: "method", Operator: "eq", Value: "POST"},
		{Field: "header", Key: "Host", Operator: "suffix", Value: "local"},
		{Field: "query", Key: "q", Operator: "eq", Value: "two words"},
		{Field: "ip", Operator: "cidr", Value: "192.0.2.0/24"},
		{Field: "body", Operator: "regex", Value: "^demo"},
	}}
	if err := p.Reload(model.Policy{CustomRules: []model.CustomRule{rule}}); err != nil {
		t.Fatal(err)
	}
	if preview := SecLang(rule); !strings.Contains(preview, "chain") || !strings.Contains(preview, "@rx ^demo") {
		t.Fatal(preview)
	}
	rule.Conditions[4].Value = "["
	if ValidateCustom(rule) == nil {
		t.Fatal("accepted malformed regex")
	}
	data := "demo" + strings.Repeat("a", 1<<16)
	req := httptest.NewRequest("POST", "http://demo.local/p?q=x&q=two+words", strings.NewReader(data))
	v := p.Inspect(model.Site{}, req, "192.0.2.9")
	if v.Action != "observe" || v.RuleID != "id" || v.MatchedPayload != "" {
		t.Fatalf("unexpected verdict: %+v", v)
	}
	got, err := io.ReadAll(req.Body)
	if err != nil || string(got) != data {
		t.Fatal("changed forwarded body")
	}
}

func TestWebhookNormalization(t *testing.T) {
	p := New()
	defer p.Close()
	if err := p.Reload(model.Policy{OpenAppSec: model.OpenAppSecConfig{Enabled: true, Mode: "detect"}}); err != nil {
		t.Fatal(err)
	}
	alert := `{"source_ip":"192.0.2.55","path":"/cart","confidence":0.83,"engine":"custom","id":"fake","headers":{"Authorization":"secret"}}`
	e, err := p.Ingest(httptest.NewRequest("POST", "/", strings.NewReader(alert)))
	if err != nil || e.ClientIP != "192.0.2.55" || e.URI != "/cart" || e.MLScore != .83 || e.Engine != "openappsec" || e.Action != "observed" || len(e.Headers) != 0 || e.ID == "fake" {
		t.Fatalf("%+v: %v", e, err)
	}
	for _, data := range []string{`{}`, `{"client_ip":"bad"}`, `{"client_ip":"::1","ml_score":2}`, alert + alert, alert + strings.Repeat(" ", 65536)} {
		if _, err := p.Ingest(httptest.NewRequest("POST", "/", strings.NewReader(data))); err == nil {
			t.Fatal("accepted invalid alert")
		}
	}
}

func TestExceptionIDsAreScopedToTheirEngine(t *testing.T) {
	p := New()
	defer p.Close()
	const ip = "192.0.2.42"
	policy := model.Policy{
		CrowdSec: model.CrowdSecConfig{Enabled: true, LAPIURL: "http://localhost", PollIntervalSec: 5},
		CustomRules: []model.CustomRule{{ID: "whitelist-example", SiteID: "site", Enabled: true, Action: "allow", Logic: "AND", Conditions: []model.Condition{
			{Field: "uri", Operator: "eq", Value: "/"},
			{Field: "rule_id", Key: "coraza", Operator: "eq", Value: "942100"},
		}}},
	}
	if err := p.Reload(policy); err != nil {
		t.Fatal(err)
	}
	if err := p.ReplaceDecisions([]model.Decision{{ID: "942100", Type: "ban", Value: ip}}); err != nil {
		t.Fatal(err)
	}
	site := model.Site{ID: "site", Engines: model.Engines{CrowdSec: true}}
	if v := p.Inspect(site, httptest.NewRequest("GET", "/", nil), ip); v.Engine != "crowdsec" {
		t.Fatal("Coraza exemption suppressed LAPI ban", v)
	}
}

func TestSemanticPipeline(t *testing.T) {
	p := New()
	defer p.Close()
	site := model.Site{ID: "demo", Engines: model.Engines{Coraza: true, Semantic: true}}
	policy := model.Policy{Semantic: model.DefaultSemanticConfig(), Coraza: model.CorazaConfig{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5}}
	reload := func() {
		t.Helper()
		if err := p.Reload(policy); err != nil {
			t.Fatal(err)
		}
	}
	check := func(path, media, body, want string) {
		t.Helper()
		method := "GET"
		if body != "" {
			method = "POST"
		}
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
		r.Header.Set("Accept-Encoding", "gzip")
		r.Header.Set("Accept", "*/*")
		if media != "" {
			r.Header.Set("Content-Type", media)
			r.Header.Set("Content-Length", strconv.Itoa(len(body)))
		}
		v := p.Inspect(site, r, "192.0.2.1")
		wantAction := ""
		if want != "" {
			wantAction = "block"
		}
		if v.Action != wantAction || want != "block" && v.Engine != want {
			t.Errorf("%s %s want %q got %+v", path, body, want, v)
		}
		if b, err := io.ReadAll(r.Body); err != nil || string(b) != body {
			t.Errorf("body changed: %q %v", b, err)
		}
	}
	search := func(q, want string) { t.Helper(); check("/search?q="+url.QueryEscape(q), "", "", want) }
	reload()
	check("/calendar/view.php?view=month&amp;time=1792252800", "", "", "")
	search("1 OR TRUE", "semantic")
	search("bash -c 'echo mogate'", "semantic")
	for _, title := range []string{"JavaScript: Basics of JavaScript Language", "union was a great select", "john+or@var.es", "zsh is the best!", "ls 300 lexus"} {
		search(title, "")
	}
	check("/contact", "application/x-www-form-urlencoded", "email=john+or@var.es", "")
	for _, attack := range []string{"javascript: alert(1)", "UN/**/ION SEL/**/ECT 42", "|getent+hosts+x", "| set /a 3482*7301", "$(whoami)", "cat /etc/passwd"} {
		search(attack, "block")
	}
	const mathQuery = "2 < 3 and 5 > 4"
	search(mathQuery, "")
	site.Engines.Semantic = false
	search(mathQuery, "coraza")
	site.Engines.Semantic = true
	policy.Coraza.ParanoiaLevel = 2
	reload()
	search("Go context cancellation", "")
	check("/api/docs", "application/json", "{\"markdown\":\"# Go\\n```go\\nfmt.Println(42)\\n```\"}", "")
	check("/graphql", "application/json", `{"query":"query Books { books { id title author { name } } }"}`, "")
	check("/api/links", "application/json", `{"url":"https://example.invalid/article?id=1&lang=zh"}`, "")
	// PL2 also matches 942131 on "strong>Go". It must remain authoritative
	// unless the operator has explicitly exempted that rule on this route.
	check("/wp-admin/post.php", "application/x-www-form-urlencoded", "content="+url.QueryEscape("<p>学习 <strong>Go</strong></p>"), "coraza")
	policy.CustomRules = []model.CustomRule{{ID: "whitelist-editor", SiteID: site.ID, Enabled: true, Action: "allow", Logic: "AND", Conditions: []model.Condition{
		{Field: "uri", Operator: "eq", Value: "/wp-admin/post.php"}, {Field: "rule_id", Key: "coraza", Operator: "eq", Value: "942131"},
	}}}
	reload()
	check("/wp-admin/post.php", "application/x-www-form-urlencoded", "content="+url.QueryEscape("<p>学习 <strong>Go</strong></p>"), "")
	search(mathQuery+" UNION SELECT 1", "block")
	check("/api/links", "application/json", `{"url":"http://169.254.169.254/latest/meta-data/"}`, "block")
	check("/wp-admin/post.php", "application/x-www-form-urlencoded", "content="+url.QueryEscape(`<p>课程录像</p><iframe src="/video"></iframe>`), "block")
	policy.Coraza.Enabled = false
	policy.CustomRules = []model.CustomRule{{ID: "whitelist-sem", SiteID: site.ID, Enabled: true, Action: "allow", Logic: "AND", Conditions: []model.Condition{
		{Field: "uri", Operator: "eq", Value: "/search"}, {Field: "rule_id", Key: "semantic", Operator: "eq", Value: "sem-sqli-tautology"},
	}}}
	reload()
	search("1 OR TRUE", "")
	search("bash -c 'echo mogate'", "semantic")
	policy.Semantic = model.SemanticConfig{}
	reload()
	search("bash -c 'echo mogate'", "")
}

// Keep the benign prefixes and adjacent payloads from the benchmark together.
// The reviewer must never discard a second signal on the same transaction.
func TestSemanticAdversarialReview(t *testing.T) {
	p := New()
	defer p.Close()
	site := model.Site{ID: "demo", Engines: model.Engines{Coraza: true, Semantic: true}}
	for _, level := range []int{1, 2} {
		if err := p.Reload(model.Policy{Semantic: model.DefaultSemanticConfig(), Coraza: model.CorazaConfig{Enabled: true, ParanoiaLevel: level, AnomalyThreshold: 5}}); err != nil {
			t.Fatal(err)
		}
		check := func(r *http.Request) {
			t.Helper()
			r.Header.Set("Accept", "*/*")
			if r.Header.Get("User-Agent") == "" {
				r.Header.Set("User-Agent", "Mozilla/5.0")
			}
			if r.ContentLength > 0 {
				r.Header.Set("Content-Length", strconv.FormatInt(r.ContentLength, 10))
			}
			if v := p.Inspect(site, r, "192.0.2.1"); v.Action != "block" || v.StatusCode != 403 {
				t.Errorf("PL%d %s => %+v", level, r.URL, v)
			}
		}
		for _, value := range []string{"2 < 3 and 5 > 4 UNION SELECT 1", "2 < 3 and 1=1 -- ", "1' OR 2 < 3 -- ", "1%20OR%20TRUE", "1 OR NOT FALSE", "bash -c 'id'"} {
			check(httptest.NewRequest("GET", "/search?q="+url.QueryEscape(value), nil))
		}
		for _, tc := range []struct{ path, body string }{
			{"/graphql", `{"query":"query Books { $(id) }"}`},
			{"/graphql", `{"query":"query Books { books { id } } ; cat /etc/passwd"}`},
			{"/api/docs", "{\"markdown\":\"# Demo\\n```sh\\n; cat /etc/passwd\\n```\"}"},
			{"/api/docs", `{"markdown":"# Demo\n<script>alert(1)</script>"}`},
			{"/api/links", `{"url":"http://127.0.0.1/admin"}`},
			{"/api/links", `{"url":"http://localhost:9443/api"}`},
			{"/api/links", `{"url":"http://2130706433/secret"}`},
		} {
			r := httptest.NewRequest("POST", tc.path, strings.NewReader(tc.body))
			r.Header.Set("Content-Type", "application/json")
			check(r)
		}
		for _, html := range []string{`<p onclick=alert(1)>学习</p>`, `<p><a href="javascript:alert(1)">link</a></p>`} {
			r := httptest.NewRequest("POST", "/wp-admin/post.php", strings.NewReader("content="+url.QueryEscape(html)))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			check(r)
		}
		r := httptest.NewRequest("GET", "/search?q="+url.QueryEscape("2 < 3 and 5 > 4"), nil)
		r.Header.Set("User-Agent", "sqlmap/1.7")
		check(r)
	}
}

func TestVibeGuardPipeline(t *testing.T) {
	p := New()
	defer p.Close()
	site := model.Site{ID: "vibe", VibeGuard: model.DefaultVibeGuard()}
	site.VibeGuard.Enabled = true
	site.VibeGuard.AdaptiveBan = false
	if err := p.Reload(model.Policy{}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ target, body, ua, policy, rule, action string }{
		{"/swagger/index.html", "", "", "off", "vibe-debug-endpoint", "block"},
		{"/graphql", `{"query":"{__schema{types{name}}}"}`, "", "off", "vibe-graphql-introspect", "block"},
		{"/graphql", `{"query":"query Books {books{id title}}"}`, "", "off", "", ""},
		{"/", "", "Googlebot", "block", "", ""},
		{"/", "", "GPTBot", "block", "vibe-ai-bot", "block"},
		{"/", "", "ClaudeBot", "challenge", "vibe-ai-bot", "challenge"},
	} {
		site.VibeGuard.AIBotPolicies = model.AIBotPolicies{}
		site.VibeGuard.AIBotPolicy = tc.policy
		r := httptest.NewRequest("POST", tc.target, strings.NewReader(tc.body))
		r.Header.Set("User-Agent", tc.ua)
		v := p.Inspect(site, r, "192.0.2.10")
		if v.Action != tc.action || v.RuleID != tc.rule || v.Action != "" && v.Engine != "vibeguard" {
			t.Errorf("%+v: %+v", tc, v)
		}
	}
}

func TestVibeAdaptiveAcrossReload(t *testing.T) {
	p := New()
	defer p.Close()
	policy := model.Policy{Semantic: model.DefaultSemanticConfig()}
	site := model.Site{ID: "vibe", Engines: model.Engines{Semantic: true}, VibeGuard: model.DefaultVibeGuard()}
	site.VibeGuard.Enabled = true
	site.VibeGuard.AdaptiveThreshold = 3
	reload := func() {
		t.Helper()
		if err := p.Reload(policy); err != nil {
			t.Fatal(err)
		}
	}
	reload()
	inspect := func(target string) model.Verdict {
		return p.Inspect(site, httptest.NewRequest("GET", target, nil), "192.0.2.1")
	}
	for _, tc := range []struct{ target, engine string }{
		{"/swagger", "vibeguard"}, {"/search?q=" + url.QueryEscape("1 OR TRUE"), "semantic"}, {"/debug/vars", "vibeguard"},
	} {
		if v := inspect(tc.target); v.Engine != tc.engine || v.Action != "block" || v.RuleID == "vibe-adaptive-ban" {
			t.Fatalf("%s: %+v", tc.target, v)
		}
	}
	reload()
	if v := inspect("/"); v.RuleID != "vibe-adaptive-ban" || v.StatusCode != 403 {
		t.Fatal(v)
	}
}

func TestCustomObservationContinuesInspection(t *testing.T) {
	p := New()
	defer p.Close()
	policy := model.Policy{
		Coraza:   model.CorazaConfig{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5},
		Semantic: model.DefaultSemanticConfig(),
		CustomRules: []model.CustomRule{{ID: "watch", Enabled: true, Action: "observe", Logic: "AND",
			Conditions: []model.Condition{{Field: "uri", Operator: "eq", Value: "/search"}}}},
	}
	if err := p.Reload(policy); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ input, engine, action string }{
		{"books", "custom", "observe"},
		{"1 OR 2=2", "coraza", "block"},
		{"<script>alert(1)</script>", "coraza", "block"},
		{"1 OR TRUE", "semantic", "block"},
	} {
		site := model.Site{ID: "demo", Engines: model.Engines{Coraza: true, Semantic: true}}
		r := httptest.NewRequest("GET", "/search?q="+url.QueryEscape(tc.input), nil)
		r.Header.Set("User-Agent", "Browser")
		r.Header.Set("Accept", "*/*")
		if v := p.Inspect(site, r, "192.0.2.1"); v.Action != tc.action || v.Engine != tc.engine {
			t.Errorf("%s: %+v", tc.input, v)
		}
	}
}

func TestPathExceptionRemovesDirectDenialsBeforeCRS(t *testing.T) {
	p := New()
	defer p.Close()
	site := model.Site{ID: "demo", Engines: model.Engines{Coraza: true, Semantic: true}}
	exemption := func(path, engine, id string) model.CustomRule {
		return model.CustomRule{ID: "whitelist-" + path + id, SiteID: site.ID, Enabled: true, Action: "allow", Logic: "AND", Conditions: []model.Condition{
			{Field: "uri", Operator: "eq", Value: path}, {Field: "rule_id", Key: engine, Operator: "eq", Value: id},
		}}
	}
	policy := model.Policy{
		Coraza:   model.CorazaConfig{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5},
		Semantic: model.DefaultSemanticConfig(),
		Patches: []model.VirtualPatch{{Enabled: true, SecLang: `SecRule REQUEST_HEADERS:X-Test "@streq audit" "id:710001,phase:1,t:none,deny,status:403,msg:'Header patch'"
SecRule REQUEST_HEADERS:X-Test "@streq audit" "id:710002,phase:2,t:none,deny,status:403,msg:'Body patch'"`}},
		CustomRules: []model.CustomRule{exemption("/submit", "coraza", "710001"), exemption("/submit", "", "710002"), exemption("/other", "custom", "710001")},
	}
	if err := p.Reload(policy); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ path, value, engine, prefix string }{
		{"/other", "books", "coraza", "710001"},
		{"/submit", "books", "", ""},
		{"/submit", "1 OR 2=2", "coraza", "942"},
		{"/submit", "<script>alert(1)</script>", "coraza", "941"},
		{"/submit", "1 OR TRUE", "semantic", "sem-sqli-"},
		{"/outside", "books", "coraza", "710001"},
	} {
		body := "q=" + url.QueryEscape(tc.value)
		r := httptest.NewRequest("POST", tc.path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Content-Length", strconv.Itoa(len(body)))
		r.Header.Set("X-Test", "audit")
		r.Header.Set("User-Agent", "Browser")
		r.Header.Set("Accept", "*/*")
		v := p.Inspect(site, r, "192.0.2.1")
		if v.Engine != tc.engine || !strings.HasPrefix(v.RuleID, tc.prefix) || (tc.engine != "" && v.Action != "block") || (tc.engine == "" && v.Action != "") {
			t.Errorf("%s %s: %+v", tc.path, tc.value, v)
		}
		if got, err := io.ReadAll(r.Body); err != nil || string(got) != body {
			t.Errorf("%s %s: lost replay body: %q %v", tc.path, tc.value, got, err)
		}
	}
}
