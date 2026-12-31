package vibeguard

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestOfficialRanges(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.Write([]byte(`{"prefixes":[{"ipv4Prefix":"192.0.2.0/24"},{"ipv6Prefix":"2001:db8::/32"}]}`))
		case "/bare":
			w.Write([]byte(`{"prefixes":[{"ipv4Prefix":"192.0.2.7"},{"ipv6Prefix":"2001:db8::7"}]}`))
		case "/private":
			w.Write([]byte(`{"prefixes":[{"ipv4Prefix":"10.0.0.1"}]}`))
		case "/zone":
			w.Write([]byte(`{"prefixes":[{"ipv6Prefix":"2001:db8::7%eth0"}]}`))
		case "/redirect":
			http.Redirect(w, r, "/ok", 302)
		case "/large":
			w.Write([]byte(strings.Repeat(" ", 512<<10) + `{"prefixes":[{"ipv4Prefix":"192.0.2.0/24"}]}`))
		case "/mixed":
			w.Write([]byte(`{"prefixes":[{"ipv4Prefix":"192.0.2.0/24"},{"ipv4Prefix":"0.0.0.0/0"}]}`))
		case "/empty":
			w.Write([]byte(`{"prefixes":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	for _, path := range []string{"/redirect", "/large", "/mixed", "/empty", "/private", "/zone", "/missing"} {
		if _, err := fetchPrefixes(context.Background(), server.URL+path); err == nil {
			t.Error(path)
		}
	}
	prefixes, err := fetchPrefixes(context.Background(), server.URL+"/ok")
	if err != nil || len(prefixes) != 2 {
		t.Fatal(prefixes, err)
	}
	if bare, err := fetchPrefixes(context.Background(), server.URL+"/bare"); err != nil || len(bare) != 2 || bare[0].String() != "192.0.2.7/32" || bare[1].String() != "2001:db8::7/128" {
		t.Fatal(bare, err)
	}
	g, s := New(), protectedSite()
	s.VibeGuard.VerifyBotIP = true
	check := func(ua, ip, path, action string) {
		t.Helper()
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("User-Agent", ua)
		if got := g.Detect(s, r, ip, nil); got.Action != action {
			t.Fatalf("%s %s %s: %+v", ua, ip, path, got)
		}
	}
	const bot = "OAI-SearchBot/1.4"
	check(bot, "192.0.2.2", "/", "challenge")
	check(bot, "192.0.2.2", "/robots.txt", "")
	g.sources.lists[0].Store(&prefixList{prefixes, time.Now().Add(time.Hour)})
	check(bot, "192.0.2.2", "/", "")
	check(bot, "::ffff:192.0.2.2", "/", "")
	check(bot, "2001:db8::1", "/", "")
	check(bot, "198.51.100.1", "/", "challenge")
	check("ChatGPT-User", "192.0.2.2", "/", "challenge")
	check("Claude-SearchBot", "192.0.2.2", "/", "challenge")
	check("YouBot", "192.0.2.2", "/", "challenge")
	check("Googlebot", "192.0.2.2", "/", "")
	check(bot, "192.0.2.2", "/.env", "block")
	check(bot+" GPTBot", "192.0.2.2", "/", "block")
	check(bot+" Claude-User", "192.0.2.2", "/", "challenge")
	g.sources.lists[0].Store(&prefixList{prefixes, time.Now().Add(-time.Second)})
	check(bot, "192.0.2.2", "/", "challenge")
	s.VibeGuard.VerifyBotIP = false
	check(bot, "192.0.2.2", "/", "")
}

func TestSourceIdentity(t *testing.T) {
	network := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	for i, agents := range [len(sources)][]string{
		{"OAI-SearchBot"}, {"ChatGPT-User"}, {"Claude-User", "Claude-SearchBot"}, {"PerplexityBot"}, {"Perplexity-User"},
		{"Meta-WebIndexer", "meta-externalfetcher/1.1"}, {"GPTBot"}, {"ChatGPT-User"},
		{"MistralAI-User"}, {"MistralAI-Index"}, {"Amzn-User"}, {"Amzn-SearchBot"}, {"DuckAssistBot"}, {"Google-Agent"},
	} {
		// Each list vouches alone, and only for its own agents.
		var b botSources
		b.lists[i].Store(&prefixList{network, time.Now().Add(time.Hour)})
		for _, c := range model.AICrawlers {
			want := slices.ContainsFunc(agents, func(ua string) bool { return strings.Contains(strings.ToLower(ua), strings.ToLower(c.Name)) }) || i == 2 && c.Name == "ClaudeBot"
			if got := b.verified(c.Name, "192.0.2.3"); got != want {
				t.Errorf("%s by %s: %v", c.Name, sources[i].url, got)
			}
		}
		for _, ua := range agents {
			if !b.verified(ua, "192.0.2.3") || b.verified(ua, "198.51.100.1") {
				t.Error(ua)
			}
		}
	}
}

func TestAnthropicOutbound(t *testing.T) {
	g, s := New(), protectedSite()
	s.VibeGuard.VerifyBotIP = true
	for _, tc := range []struct{ ua, ip, action string }{
		{"Claude-User", "160.79.106.122", ""},
		{"Mozilla/5.0 (compatible; Claude-User/1.0; +Claude-User@anthropic.com)", "::ffff:160.79.104.10", ""},
		{"Claude-User", "153.61.216.1", ""},
		{"Claude-User", "160.79.103.255", "challenge"},
		{"Claude-User", "160.79.112.0", "challenge"},
		{"Claude-User", "153.61.224.0", "challenge"},
		{"Claude-SearchBot", "160.79.106.122", "challenge"},
		{"ChatGPT-User", "160.79.106.122", "challenge"},
		{"Claude-User ChatGPT-User", "160.79.106.122", "challenge"},
		{"Claude-User GPTBot", "160.79.106.122", "block"},
	} {
		r := httptest.NewRequest("POST", "/api/me/mcp", nil)
		r.Header.Set("User-Agent", tc.ua)
		if got := g.Detect(s, r, tc.ip, nil); got.Action != tc.action {
			t.Errorf("%+v: %+v", tc, got)
		}
	}
	r := httptest.NewRequest("GET", "/.env", nil)
	r.Header.Set("User-Agent", "Claude-User")
	if got := g.Detect(s, r, "160.79.106.122", nil); got.Action != "block" {
		t.Fatal(got)
	}
}
