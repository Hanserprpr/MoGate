package main

import (
	"crypto/rand"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"mogate/internal/storage"
)

func TestFixtures(t *testing.T) {
	seen := make(map[sample]bool)
	checkSample := func(s sample) {
		t.Helper()
		if seen[s] {
			t.Fatalf("duplicate fixture %s", s.describe())
		}
		seen[s] = true
		u, err := url.ParseRequestURI(s.path)
		if err != nil || u.IsAbs() || u.Host != "" || !strings.HasPrefix(s.path, "/") {
			t.Fatalf("invalid local URI %q", s.path)
		}
		if s.contentType == "application/json" && !json.Valid([]byte(s.body)) {
			t.Errorf("invalid JSON %s", s.describe())
		}
	}
	for _, g := range attacks() {
		for _, s := range g.cases {
			checkSample(s)
		}
	}
	if len(attacks()) != 7 || len(seen) != 80 {
		t.Fatalf("core: %d", len(seen))
	}
	for _, s := range evasions() {
		checkSample(s)
	}
	if len(seen) != 96 {
		t.Fatalf("all attacks: %d", len(seen))
	}
	if len(benign()) != 48 {
		t.Fatal("boundary count")
	}
	for _, s := range benign() {
		checkSample(s)
	}
	counts := map[string]int{}
	for _, s := range conventionalBenign() {
		checkSample(s)
		switch {
		case s.header != "":
			counts["headers"]++
		case strings.HasPrefix(s.path, "/search?q="):
			counts["search"]++
		case s.method == "GET":
			counts["pages"]++
		case s.contentType == "application/x-www-form-urlencoded":
			if _, err := url.ParseQuery(s.body); err != nil {
				t.Fatal(err)
			}
			counts["forms"]++
		case strings.HasPrefix(s.contentType, "multipart/"):
			_, params, err := mime.ParseMediaType(s.contentType)
			if err != nil {
				t.Fatal(err)
			}
			part, err := multipart.NewReader(strings.NewReader(s.body), params["boundary"]).NextPart()
			if err != nil || part.FileName() == "" {
				t.Fatalf("invalid upload %s", s.path)
			}
			counts["forms"]++
		default:
			counts["api"]++
		}
	}
	if len(conventionalBenign()) != 200 || counts["headers"] != 30 || counts["search"] != 40 || counts["pages"] != 40 || counts["forms"] != 30 || counts["api"] != 60 {
		t.Fatalf("conventional: %v", counts)
	}
}

func TestTrafficAndPercentiles(t *testing.T) {
	var l load
	counts := map[sample]int{}
	for i := range 300 {
		s, attack := traffic(uint64(i), true)
		if attack {
			counts[s]++
		}
		if _, a := traffic(uint64(i), false); a {
			t.Fatal("positive in normal load")
		}
		l.latency = append(l.latency, time.Duration(i+1)*time.Millisecond)
	}
	for _, s := range positive {
		if counts[s] != 20 {
			t.Fatalf("unexpected mix %v", counts)
		}
	}
	l.n = len(l.latency)
	if l.percentile(50) != 150 || l.percentile(95) != 285 || l.percentile(99) != 297 {
		t.Fatal("bad nearest rank")
	}
}

func TestStrictScoring(t *testing.T) {
	var b benchmark
	for _, r := range []result{{code: 403}, {code: 429}, {code: 400, rule: "200002"}, {code: 200, body: okBody}} {
		b.checks = append(b.checks, check{site: "site-1", group: "positive", r: r, ok: r.blocked()})
	}
	for _, r := range []result{{code: 200, body: okBody}, {code: 403}} {
		b.checks = append(b.checks, check{site: "site-1", group: "正常业务", r: r, ok: r.passed()})
	}
	if a := b.tally("site-1", ""); a.n != 4 || a.hit != 2 || a.invalid != 0 || a.rejected != 1 {
		t.Fatalf("bad score %+v", a)
	}
	if !strings.Contains(b.render(), "异常或不完整，未评分") {
		t.Fatal("incorrect confusion matrix")
	}
	b.checks = append(b.checks, check{site: "site-1", group: "正常业务", r: result{code: 500}})
	if b.tally("site-1", "正常业务").invalid != 1 {
		t.Fatal("server error treated as FP")
	}
}

func TestIsolatedSeed(t *testing.T) {
	for _, perf := range []bool{false, true} {
		dir := t.TempDir()
		const upstream = "http://127.0.0.1:30001"
		if err := seed(dir, upstream, 30002, perf, rand.Text()); err != nil {
			t.Fatal(err)
		}
		st, err := storage.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		sites, err := st.Sites()
		if err != nil {
			t.Fatal(err)
		}
		if st.FirstRun || len(sites) < 2 {
			t.Fatal("missing isolated sites")
		}
		for _, s := range sites {
			if s.ListenPort != 30002 || len(s.Upstreams) != 1 || s.Upstreams[0].URL != upstream || !s.Engines.Coraza || s.Mode != "protect" {
				t.Fatalf("unsafe site %+v", s)
			}
		}
		if err = st.Close(); err != nil {
			t.Fatal(err)
		}
		b := benchmark{db: map[string]aggregate{}}
		if err = b.readDB(dir, perf); err != nil {
			t.Fatal(err)
		}
		for _, a := range b.db {
			if a.ratio() != "—" {
				t.Fatal("nonempty ratio")
			}
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAdditionalChecksAndReport(t *testing.T) {
	var b benchmark
	passResult := result{code: 200, body: okBody}
	block := result{code: 403, engine: "coraza", rule: "123"}
	for _, site := range []string{"site-1", "pl2"} {
		for _, g := range attacks() {
			for _, s := range g.cases {
				b.checks = append(b.checks, check{site, g.name, s, block, true})
			}
		}
		for _, s := range benign() {
			r := passResult
			if s == editors[0].request || s == editors[1].request {
				r = block
			}
			b.checks = append(b.checks, check{site, boundaryGroup, s, r, r.passed()})
		}
	}
	for i, e := range editors {
		b.checks = append(b.checks, check{[]string{"wordpress", "rich-text"}[i], e.preset, e.request, passResult, true})
	}
	calls := map[string]int{}
	w := instance{ctx: t.Context(), base: "http://127.0.0.1"}
	w.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		response := &http.Response{StatusCode: 200, Header: make(http.Header)}
		body := okBody
		switch r.URL.Path {
		case "/api/v1/auth/login":
			body = `{"data":{"token":"demo"}}`
		case "/api/v1/engines":
			if r.Header.Get("Authorization") != "Bearer demo" {
				t.Fatal("missing authentication")
			}
			body = `{"data":{"coraza":{"version":"Coraza v3.9.0 + OWASP CRS v4.25.0"},"semantic":{"version":"1.0.0"}}}`
		default:
			calls[r.Host]++
			n := calls[r.Host]
			if n <= 16 || (r.Host == "pl2.test" && n == 17) {
				response.StatusCode = 403
				response.Header.Set("X-MoGate-Engine", "semantic")
			}
		}
		response.Body = io.NopCloser(strings.NewReader(body))
		return response, nil
	})
	b.env.readEngineVersions(&w, []byte("MoGate control plane http://127.0.0.1:1234\n"), "test")
	if b.env.semantic != "1.0.0" {
		t.Fatal("missing API version")
	}
	if err := b.additionalChecks(&w); err != nil {
		t.Fatal(err)
	}
	if calls["site-1.test"] != 216 || calls["pl2.test"] != 216 || len(b.issues) != 0 {
		t.Fatalf("calls %v issues %v", calls, b.issues)
	}
	report := b.render()
	for _, want := range []string{
		"Coraza v3.9.0 · OWASP CRS v4.25.0 · 墨关语义引擎 v1.0.0",
		"80/80 · 100.00%", "| 语义防绕过对抗 | 16/16 · 100.00% | 16/16 · 100.00%", "96/96 · 100.00%",
		"<code>coraza</code> 80、<code>semantic</code> 16",
		"| Tier 1 常规业务 | PL1 | 96 | 0 | 200 | 0 | 0.00% (0/200)",
		"| Tier 1 常规业务 | PL2 | 96 | 0 | 199 | 1 | 0.50% (1/200)",
		"| Tier 2 边界压力 | PL1 | 96 | 0 | 46 | 2 | 4.17% (2/48)",
		"预设后 PL1 边界 FPR（估算）：0.00% (0/48)", "wordpress", "rich_text_editor",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(report, "品牌迁移前") {
		t.Fatal("stale report")
	}
}

func TestEvasionMissesAreReported(t *testing.T) {
	var b benchmark
	w := instance{ctx: t.Context(), base: "http://127.0.0.1"}
	w.client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(okBody))}, nil
	})
	if err := b.additionalChecks(&w); err != nil {
		t.Fatal(err)
	}
	if len(b.issues) != 32 || !strings.Contains(b.render(), "| 语义防绕过对抗 | 0/16 · 0.00% | 0/16 · 0.00% |") {
		t.Fatal("unexpected passes must be flagged at both levels")
	}
}
