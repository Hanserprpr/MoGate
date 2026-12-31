package vibeguard

import (
	"errors"
	"io"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"mogate/internal/model"
)

func protectedSite() model.Site {
	s := model.Site{ID: "a", VibeGuard: model.DefaultVibeGuard()}
	s.VibeGuard.Enabled = true
	return s
}

func TestPaths(t *testing.T) {
	g, s := New(), protectedSite()
	for rule, paths := range map[string][]string{
		"vibe-debug-endpoint":  append([]string{"/Swagger/index.html", "/tmp/../DEBUG//pprof/", "/v3/api-docs/group", "/actuator/health"}, debugPaths...),
		"vibe-source-artifact": strings.Fields("/app.js.map /a.css.map /a.mjs.map /a.cjs.map /a.sql /b.BAK /x.swp /x.swo /x.orig /x.old /x.save /.DS_Store /dir/.vscode/tasks.json /.cursor/rules /.idea /docker-compose.yml /docker-compose.yaml /Dockerfile /package.json /package-lock.json /pnpm-lock.yaml /yarn.lock /tsconfig.json /composer.json /go.mod /go.sum /.env /app/.env.preview"),
		"":                     strings.Fields("/swaggering /metrics2 /docs/swagger /api-docs2 /app.js.map.png /config/.environment /foo/package.jsonx /go.modern /?next=/swagger"),
	} {
		for _, target := range paths {
			r := httptest.NewRequest("GET", target, nil)
			before := r.URL.String()
			v := g.Detect(s, r, "ip", nil)
			if v.RuleID != rule || r.URL.String() != before || rule != "" && (v.Action != "block" || v.StatusCode != 403 || v.AttackType != "Exposure") {
				t.Errorf("%s: %+v", target, v)
			}
			if v := g.Detect(s, r, "ip", func(id string) bool { return id == rule }); v.Action != "" {
				t.Errorf("exception %s: %+v", target, v)
			}
		}
	}
	s.VibeGuard.Enabled = false
	if g.Detect(s, nil, "", nil).Action != "" {
		t.Fatal("disabled")
	}
}

func TestGraphQL(t *testing.T) {
	g, s := New(), protectedSite()
	for _, tc := range []struct {
		target, body string
		block        bool
	}{
		{"/v1/GraphQL", `{"query":"query Books { books { id title author { name } } }"}`, false},
		{"/api", `{"query":"{ books { __typename } }","variables":{"x":"__schema"}}`, false},
		{"/graphql", `{"query":"{ search(q: \"__type\") # __schema\n }"}`, false},
		{"/api", `{"query":"query { alias: __schema {types{name}} }"}`, true},
		{"/api", `[{"query":"{id}"},{"query":"{\u005f_type(name: \"User\"){name}}"}]`, true},
		{"/graphql", "{ # hello\n __type (name:\"Book\") {name} }", true},
		{"/api?query=ok&query=%7B__schema%7Btypes%7D%7D", "unchanged", true},
		{"/graphql", strings.Repeat(" ", bodyLimit) + "{__schema}", false},
	} {
		src := strings.NewReader(tc.body)
		r := httptest.NewRequest("POST", tc.target, src)
		r.Header.Set("Content-Type", "application/json")
		v := g.Detect(s, r, "ip", nil)
		if (v.RuleID == "vibe-graphql-introspect") != tc.block || len(tc.body)-src.Len() > bodyLimit {
			t.Errorf("%s: %+v", tc.target, v)
		}
		if v := g.Detect(s, r, "ip", func(id string) bool { return id == "vibe-graphql-introspect" }); v.Action != "" {
			t.Error(v)
		}
		if got, err := io.ReadAll(r.Body); err != nil || string(got) != tc.body {
			t.Fatal("body changed", err)
		}
	}
}

type brokenBody struct {
	io.Reader
	closed bool
}

func (b *brokenBody) Close() error { b.closed = true; return nil }
func TestReplayReadFailure(t *testing.T) {
	errWire := errors.New("wire")
	b := &brokenBody{Reader: io.MultiReader(strings.NewReader("partial"), readFailure{errWire})}
	r := httptest.NewRequest("POST", "/graphql", b)
	New().Detect(protectedSite(), r, "ip", nil)
	got, err := io.ReadAll(r.Body)
	if string(got) != "partial" || err != errWire || b.closed {
		t.Fatal(string(got), err, b.closed)
	}
	r.Body.Close()
	if !b.closed {
		t.Fatal("original body not closed")
	}
}

func TestBots(t *testing.T) {
	g, s := New(), protectedSite()
	r := httptest.NewRequest("GET", "/", nil)
	for _, ua := range []string{"Googlebot", "Bingbot", "Baiduspider", "DuckDuckBot", "YandexBot", "Applebot", "Mozilla/5.0 Chrome/131.0 Safari/537.36", "NotGPTBot"} {
		r.Header.Set("User-Agent", ua)
		if v := g.Detect(s, r, "ip", nil); v.Action != "" {
			t.Errorf("%s: %+v", ua, v)
		}
	}
	for _, ua := range strings.Fields("GPTBot ChatGPT-User OAI-SearchBot ClaudeBot Claude-Web anthropic-ai ByteSpider PerplexityBot Perplexity-User CCBot Google-Extended Amazonbot Applebot-Extended Meta-ExternalAgent Meta-ExternalFetcher Amzn-SearchBot Amzn-User MistralAI-Index MistralAI-Training MistralAI-User DuckAssistBot Google-Agent Diffbot cohere-ai cohere-training-data-crawler omgili webz.io timpiBot YouBot AI2Bot FriendlyCrawler Scrapy") {
		r.Header.Set("User-Agent", "Mozilla/5.0 (compatible; "+ua+"/1.0)")
		for policy, status := range map[string]int{"off": 0, "block": 403, "challenge": 429} {
			s.VibeGuard.AIBotPolicies = model.AIBotPolicies{}
			s.VibeGuard.AIBotPolicy = policy
			if v := g.Detect(s, r, "ip", nil); v.StatusCode != status || status != 0 && (v.RuleID != "vibe-ai-bot" || v.MatchedPayload != r.UserAgent()) {
				t.Errorf("%s %s: %+v", ua, policy, v)
			}
			if v := g.Detect(s, r, "ip", func(id string) bool { return id == "vibe-ai-bot" }); v.Action != "" {
				t.Error(v)
			}
		}
	}
}

func TestAdaptiveWindowAndExpiry(t *testing.T) {
	g, s := New(), protectedSite()
	now := time.Now()
	g.now = func() time.Time { return now }
	s.VibeGuard.AdaptiveThreshold = 2
	r := httptest.NewRequest("GET", "/", nil)
	for _, engine := range []string{"cc", "ipfilter", "geo", "crowdsec"} {
		g.RecordBlock(s, "ip", engine)
	}
	g.RecordBlock(s, "ip", "semantic")
	now = now.Add(300 * time.Second)
	g.RecordBlock(s, "ip", "coraza")
	if g.Detect(s, r, "ip", nil).Action != "" {
		t.Fatal("expired hit")
	}
	g.RecordBlock(s, "ip", "apishield")
	other := s
	other.ID = "b"
	if g.Detect(other, r, "ip", nil).Action != "" || g.Detect(s, r, "other", nil).Action != "" || g.Detect(s, r, "ip", func(id string) bool { return id == "vibe-adaptive-ban" }).Action != "" {
		t.Fatal("wrong ban scope")
	}
	now = now.Add(899 * time.Second)
	g.RecordBlock(s, "ip", "custom")
	if v := g.Detect(s, r, "ip", nil); v.RuleID != "vibe-adaptive-ban" || v.MatchedPayload != "ip" {
		t.Fatal(v)
	}
	now = now.Add(time.Second)
	if g.Detect(s, r, "ip", nil).Action != "" || len(g.entries) != 0 {
		t.Fatal("ban extended")
	}
}

func TestAdaptiveBoundConcurrent(t *testing.T) {
	g, s := New(), protectedSite()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for j := range maxEntries/8 + 1 {
				ip := strconv.Itoa(j*8 + i)
				g.RecordBlock(s, ip, "custom")
				g.banned(key{s.ID, ip})
				g.RecordBlock(s, "shared", "vibeguard")
			}
		})
	}
	wg.Wait()
	if len(g.entries) != maxEntries || g.order.Len()+g.bans.Len() != maxEntries || !g.banned(key{s.ID, "shared"}) {
		t.Fatal("tracker bound or shared ban")
	}
}

func TestGraphQLAcrossRoutes(t *testing.T) {
	g, s := New(), protectedSite()
	for _, tc := range []struct {
		target, media, body string
		block               bool
	}{
		{`/?a=fragment+FullType+on+__Type+{++kind++name}`, "", "", true},
		{`/?a={__type+(name:+"User")+{name+fields{name}}}`, "", "", true},
		{"/?a=ok&a=__schema+%7Btypes%7D", "", "", true},
		{"/?a=the+word+__type+is+reserved", "", "", false},
		{"/graphql", "application/json", `{"query":"query Books { books { id __typename } }"}`, false},
		{"/api", "application/json", `{"data":{"operation":"fragment FullType on __Type { kind name }"}}`, true},
		{"/api", "application/x-www-form-urlencoded", "op=%7B%5F%5Fschema+%7Btypes%7D%7D", true},
		{"/api", "application/octet-stream", "{__type(name:\"User\"){name}}", true},
		{"/notes", "text/plain", "Reserved name: __type (internal field)", false},
		{"/notes", "text/plain", "The field __type is reserved.", false},
	} {
		method := "GET"
		if tc.body != "" {
			method = "POST"
		}
		r := httptest.NewRequest(method, tc.target, strings.NewReader(tc.body))
		r.Header.Set("Content-Type", tc.media)
		v := g.Detect(s, r, "ip", nil)
		if tc.block && (v.RuleID != "vibe-graphql-introspect" || v.StatusCode != 403) || !tc.block && v.Action != "" {
			t.Errorf("%+v: %+v", tc, v)
		}
		if got, err := io.ReadAll(r.Body); err != nil || string(got) != tc.body {
			t.Fatal("body changed", err)
		}
	}
}

func TestGraphQLDoesNotBufferGRPC(t *testing.T) {
	src := strings.NewReader("first frame")
	r := httptest.NewRequest("POST", "/demo/Stream", src)
	r.ProtoMajor = 2
	r.Header.Set("Content-Type", "application/grpc+proto")
	New().Detect(protectedSite(), r, "ip", nil)
	if src.Len() != len("first frame") {
		t.Fatal("consumed streaming gRPC data")
	}
}

func TestBotCategories(t *testing.T) {
	g, s := New(), protectedSite()
	detect := func(ua, path string) model.Verdict {
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("User-Agent", ua)
		return g.Detect(s, r, "192.0.2.1", nil)
	}
	for _, tc := range []struct{ ua, action string }{
		{"OAI-SearchBot/1.4", ""}, {"Claude-SearchBot", ""}, {"PerplexityBot", ""},
		{"GPTBot", "block"}, {"ClaudeBot", "block"}, {"CCBot", "block"},
		{"ChatGPT-User", ""}, {"Claude-User", ""}, {"Perplexity-User", ""},
		{"MistralAI-Index", ""}, {"MistralAI-User", ""}, {"MistralAI-Training", "block"},
		{"Amzn-SearchBot", ""}, {"Amzn-User", ""}, {"DuckAssistBot/1.2", ""}, {"Google-Agent", ""},
		{"Scrapy", "challenge"}, {"Diffbot", "challenge"}, {"Amazonbot", "challenge"},
		{"OAI-SearchBot/1.4 Scrapy/1.0 GPTBot/1.0", "block"},
		{"gptbot/1.0 chatgpt-user", "block"},
	} {
		if got := detect(tc.ua, "/"); got.Action != tc.action {
			t.Errorf("%s: %+v", tc.ua, got)
		}
	}
	if got := detect("OAI-SearchBot", "/.env"); got.RuleID != "vibe-source-artifact" {
		t.Fatal(got)
	}
	s.VibeGuard.AIBotPolicies = model.AIBotPolicies{Search: "challenge", Training: "allow", User: "block", Other: "allow"}
	for _, tc := range []struct{ ua, action string }{
		{"Mozilla/5.0 (compatible; Claude-SearchBot/1.0)", "challenge"},
		{"GPTBot", ""}, {"ClaudeBot", ""}, {"Claude-User", "block"}, {"Scrapy", ""},
		{"Googlebot", ""}, {"Bingbot", ""}, {"Baiduspider", ""},
	} {
		if got := detect(tc.ua, "/"); got.Action != tc.action {
			t.Errorf("%s: %+v", tc.ua, got)
		}
	}
	if got := detect("OAI-SearchBot", "/robots.txt"); got.Action != "" {
		t.Fatal(got)
	}
	if got := detect("Claude-User", "/robots.txt"); got.Action != "block" {
		t.Fatal(got)
	}
}
