package vibeguard

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestMetaWebIndexerNetwork(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	const doc = `{"data":{"resource":"32934","query_endtime":"2026-12-30T08:00:00","prefixes":[{"prefix":"192.0.2.0/24","timelines":[{"endtime":"2026-12-30T08:00:00"}]},{"prefix":"198.51.100.0/24","timelines":[{"endtime":"2026-12-24T08:00:00"}]}]}}`
	for _, invalid := range []string{strings.ReplaceAll(doc, "32934", "1234"), strings.ReplaceAll(doc, "12-30", "12-27"), strings.ReplaceAll(doc, "192.0.2.0/24", "0.0.0.0/0")} {
		if _, err := parseMetaRoutes([]byte(invalid), now); err == nil {
			t.Error("invalid routes accepted")
		}
	}
	network, err := parseMetaRoutes([]byte(doc), now)
	if err != nil || len(network) != 1 {
		t.Fatal(network, err)
	}
	g, s := New(), protectedSite()
	s.VibeGuard.VerifyBotIP = true
	for i, source := range sources {
		if source.url == metaRoutes {
			g.sources.lists[i].Store(&prefixList{network, time.Now().Add(time.Hour)})
		}
	}
	for _, tc := range []struct{ ua, ip, policy, want string }{
		{"Mozilla/5.0 (compatible; meta-webindexer/1.1)", "192.0.2.1", "allow", ""},
		{"Meta-WebIndexer", "198.51.100.1", "allow", "challenge"},
		{"Meta-WebIndexer/1.1 (+https://example.test/meta-webindexer)", "192.0.2.1", "allow", ""},
		{"Meta-WebIndexer YouBot", "192.0.2.1", "allow", "challenge"},
		{"Meta-WebIndexer", "192.0.2.1", "block", "block"},
		{"Meta-WebIndexer", "192.0.2.1", "challenge", "challenge"},
		{"Meta-WebIndexer Meta-ExternalAgent", "192.0.2.1", "allow", "block"},
		{"notmeta-webindexer", "192.0.2.1", "block", ""},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("User-Agent", tc.ua)
		s.VibeGuard.AIBotPolicies.Search = tc.policy
		if got := g.Detect(s, r, tc.ip, nil); got.Action != tc.want {
			t.Errorf("%+v got %+v", tc, got)
		}
	}
	for _, c := range model.AICrawlers {
		if model.MatchAIBot(strings.ToLower(c.Name)+"/1.0") != c.Name {
			t.Error(c.Name)
		}
	}
}
