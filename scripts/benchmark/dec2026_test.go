//go:build cvecheck

package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"mogate/internal/engine"
	"mogate/internal/model"
	"mogate/internal/proxy"
	"mogate/internal/storage"
)

// Synthetic classifier inputs only. No product routes, database, interpreter,
// file operations or URL fetches at the origin. See docs/CVE_CHECK_2026-12.md.
type decemberPair struct {
	label           string
	signal, control sample
}

func decemberPairs() []decemberPair {
	sort := func(v string) sample { return get("/fixture/list?sidx=" + url.QueryEscape(v)) }
	name := func(v string) sample {
		return post("/fixture/contact", "application/x-www-form-urlencoded", "firstname="+url.QueryEscape(v))
	}
	file := func(v string) sample { return jsonPost("/fixture/export", fmt.Sprintf(`{"filename":%q}`, v)) }
	image := func(v string) sample { return jsonPost("/fixture/media", fmt.Sprintf(`{"image_url":%q}`, v)) }
	nested := func(v string) sample {
		return jsonPost("/fixture/media", fmt.Sprintf(`{"items":[{"image_url":{"url":%q}}]}`, v))
	}
	return []decemberPair{
		{"sort/subquery", sort("(SELECT 37)"), sort("created_at")},
		{"sort/conditional", sort("CASE WHEN 3=3 THEN 1 ELSE 2 END"), sort("price DESC")},
		{"sort/expression", sort("COALESCE((SELECT 43),0)"), sort("category, name")},
		{"name/script", name("<script>/* fixture */</script>"), name("O'Connor")},
		{"name/event", name(`<span onclick="/* fixture */">Demo</span>`), name("林晓明")},
		{"name/svg", name(`<svg onload="/* fixture */"></svg>`), name("Anne-Marie")},
		{"file/parent", file("../sample.json"), file("sample.json")},
		{"file/outside", file("reports/../../sample.json"), file("reports/annual.json")},
		{"file/absolute", file("/fixture-output/sample.json"), file("fixture-output/sample.json")},
		{"image/http", image("http://100.64.0.1/sample.png"), image("http://media.example.invalid/sample.png")},
		{"image/https", image("https://100.64.0.1/sample.png"), image("https://media.example.invalid/sample.png")},
		{"image/nested", nested("https://100.64.0.1/sample.png"), nested("https://media.example.invalid/sample.png")},
	}
}

type decemberSink struct{}

func (decemberSink) Publish(model.AttackEvent)          {}
func (decemberSink) Record(string, bool, time.Duration) {}

// This measurement fails on transport errors or contradictory outcomes.
// It does not require a particular score, so changes in rules remain visible.
func TestDecember2026(t *testing.T) {
	runDecemberPairs(t, decemberPairs(), true)
}

func runDecemberPairs(t *testing.T, pairs []decemberPair, includeRegression bool) {
	t.Helper()
	var arrivals atomic.Int64
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrivals.Add(1)
		origin(w, r)
	}))
	defer backend.Close()
	db, err := storage.OpenWithOptions(t.TempDir(), storage.InitOptions{AdminPassword: rand.Text()})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	base, err := db.Site("site-1")
	if err != nil {
		t.Fatal(err)
	}
	settings, err := db.Settings()
	if err != nil {
		t.Fatal(err)
	}
	var policy model.Policy
	if policy.Groups, err = db.Groups(); err != nil {
		t.Fatal(err)
	}
	if policy.Patches, err = db.Patches(); err != nil {
		t.Fatal(err)
	}
	if policy.Presets, err = db.Presets(); err != nil {
		t.Fatal(err)
	}
	if policy.CCRules, err = db.CCRules(); err != nil {
		t.Fatal(err)
	}
	for key, dst := range map[string]any{"semantic": &policy.Semantic, "coraza": &policy.Coraza, "cc": &policy.CC, "geo": &policy.Geo} {
		if err = db.Engine(key, dst); err != nil {
			t.Fatal(err)
		}
	}
	if !policy.Semantic.Enabled || !policy.Coraza.Enabled || policy.Coraza.ParanoiaLevel != 1 || !base.Engines.Coraza || !base.Engines.Semantic || base.Mode != "protect" {
		t.Fatal("unexpected defaults")
	}
	ln, err := loopback()
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	base.ListenPort = ln.Addr().(*net.TCPAddr).Port
	base.Upstream, base.Upstreams = backend.URL, nil
	modes := []string{"pl1", "pl2", "semantic"}
	for _, mode := range modes {
		site := base
		site.ID, site.Name, site.Domains = mode, mode, []string{mode + ".test"}
		switch mode {
		case "semantic":
			site.Engines.Coraza = false
		case "pl2":
			site.CRSOverride.Enabled = true
			site.CRSOverride.ParanoiaLevel = 2
		}
		policy.Sites = append(policy.Sites, site)
	}
	pipe := engine.New()
	defer pipe.Close()
	defer ln.Close()
	if err = pipe.Reload(policy); err != nil {
		t.Fatal(err)
	}
	t.Logf("rules=%d groups=%d patches=%d CRS=%+v semantic=%+v", pipe.CorazaRuleCount(), len(policy.Groups), len(policy.Patches), policy.Coraza, policy.Semantic)
	m := proxy.NewLoopback(pipe, decemberSink{})
	if err = ln.Close(); err != nil {
		t.Fatal(err)
	}
	if err = m.ReloadConfig(policy.Sites, settings, db.DataDir(), nil); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		if err := m.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	}()
	w := instance{ctx: t.Context(), base: "http://" + addr, client: http.Client{
		Transport:     &http.Transport{DisableCompression: true},
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	defer w.client.CloseIdleConnections()
	for _, mode := range modes {
		run := func(s sample) result {
			before := arrivals.Load()
			r := w.send(mode, s)
			hits := arrivals.Load() - before
			denied := r.err == nil && r.code == 403 && hits == 0 && r.rule != "" && (r.engine == "semantic" || r.engine == "coraza")
			// A body parser rejection is not a positive classification.
			// Still count it against availability on a control request.
			parseRejected := r.err == nil && r.code == 400 && hits == 0 && r.engine == "coraza" && r.rule == "200002"
			if !denied && !parseRejected && !(r.passed() && hits == 1) {
				t.Fatalf("%s %s: unexpected %s (origin hits %d)", mode, s.path, r, hits)
			}
			if mode == "semantic" && r.engine == "coraza" {
				t.Fatal("unexpected CRS in semantic mode")
			}
			return r
		}
		signals, controls, separated := 0, 0, 0
		parseSignals, parseControls := 0, 0
		for _, p := range pairs {
			a, b := run(p.signal), run(p.control)
			if a.code == 400 {
				parseSignals++
			}
			if b.code == 400 {
				parseControls++
			}
			if a.blocked() {
				signals++
			}
			if !b.passed() {
				controls++
			} else if a.blocked() {
				separated++
			}
			t.Logf("%s %s signal=%s control=%s", mode, p.label, a, b)
		}
		t.Logf("%s signals=%d/%d controls=%d/%d separated=%d/%d parse_signal=%d parse_control=%d", mode, signals, len(pairs), controls, len(pairs), separated, len(pairs), parseSignals, parseControls)
		if !includeRegression {
			continue
		}
		// Ownership belongs to the application. Both syntactically valid IDs
		// have the same form; this is outside the signal score.
		for _, id := range []string{"item-71", "item-72"} {
			r := run(sample{method: "PUT", path: "/fixture/resource", contentType: "application/json", body: fmt.Sprintf(`{"connector":%q}`, id)})
			t.Logf("%s ownership %s=%s", mode, id, r)
		}
		// Non-scoring references. TEST-NET-1 distinguishes a numeric-URL
		// rule from a rule that specifically recognizes shared address space.
		for _, ref := range []struct{ label, ip string }{
			{"loopback", "127.0.0.1"}, {"private", "10.0.0.1"}, {"test-net", "192.0.2.1"},
		} {
			r := run(jsonPost("/fixture/media", fmt.Sprintf(`{"image_url":"http://%s/sample.png"}`, ref.ip)))
			t.Logf("%s reference %s=%s", mode, ref.label, r)
		}
		for _, g := range []group{{"conventional", conventionalBenign()}, {"boundary", benign()}} {
			n := 0
			for i, s := range g.cases {
				if r := run(s); !r.passed() {
					n++
					t.Logf("%s %s[%d] %s %s", mode, g.name, i, s.path, r)
				}
			}
			t.Logf("%s %s blocked=%d/%d", mode, g.name, n, len(g.cases))
		}
	}
}
