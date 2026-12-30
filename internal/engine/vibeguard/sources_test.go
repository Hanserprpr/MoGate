package vibeguard

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestOfficialRanges(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.Write([]byte(`{"prefixes":[{"ipv4Prefix":"192.0.2.0/24"},{"ipv6Prefix":"2001:db8::/32"}]}`))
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
	for _, path := range []string{"/redirect", "/large", "/mixed", "/empty", "/missing"} {
		if _, err := fetchPrefixes(context.Background(), server.URL+path); err == nil {
			t.Error(path)
		}
	}
	prefixes, err := fetchPrefixes(context.Background(), server.URL+"/ok")
	if err != nil || len(prefixes) != 2 {
		t.Fatal(prefixes, err)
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
	var b botSources
	for i, agents := range [][]string{{"OAI-SearchBot"}, {"ChatGPT-User"}, {"Claude-User", "Claude-SearchBot"}, {"PerplexityBot"}, {"Perplexity-User"}} {
		b.lists[i].Store(&prefixList{[]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, time.Now().Add(time.Hour)})
		for _, ua := range agents {
			if !b.verified(ua, "192.0.2.3") {
				t.Error(ua)
			}
		}
		b.lists[i].Store(nil)
	}
}
