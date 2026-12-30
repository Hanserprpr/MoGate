package engine

import (
	"io"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"mogate/internal/model"
)

func TestProjectedJSONNames(t *testing.T) {
	p := New()
	defer p.Close()
	cfg := model.Policy{Semantic: model.DefaultSemanticConfig(), Coraza: model.CorazaConfig{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5}}
	site := model.Site{Mode: "protect", ID: "local", Engines: model.Engines{Coraza: true, Semantic: true}}
	reload := func() {
		t.Helper()
		if err := p.Reload(cfg); err != nil {
			t.Fatal(err)
		}
	}
	reload()
	const key = "/data/个人开发/计划"
	const body = `{"folders":{"/data/个人开发/计划":{"count":1,"title":"春季","empty":{}}},"page":1}`
	check := func(body string, block bool) {
		t.Helper()
		r := httptest.NewRequest("POST", "/catalog", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Content-Length", strconv.Itoa(len(body)))
		r.Header.Set("User-Agent", "Example/1")
		r.Header.Set("Accept", "application/json")
		v := p.Inspect(site, r, "192.0.2.10")
		if block && (v.Action != "block" || v.StatusCode != 403) || !block && v.Action != "" {
			t.Errorf("expected block=%t got %q %s", block, v.Action, v.RuleID)
		}
		if b, err := io.ReadAll(r.Body); err != nil || string(b) != body {
			t.Error("non-identical replay")
		}
	}
	check(body, false)
	for _, extra := range []string{`"q":"1 OR 2=2"`, `"x":"<script>alert(1)</script>"`, `"a":"sync/*"`, `"a":"/*"`, `"a":1,"A":2`, `"a":1,"a":2`, `"a.b":1,"a":{"b":1}`, `"array":[1]`, `"nested":{"other/*":1}`, `"x":"\u0041"`} {
		t.Run("adjacent", func(t *testing.T) { check(strings.Replace(body, `"page":1`, extra, 1), true) })
	}
	check(strings.Replace(body, key, "/data/*", 1), true)
	site.Engines.Semantic = false
	check(body, true)
	site.Engines.Semantic = true
	cfg.Semantic.VerifyCorazaFP = false
	reload()
	check(body, true)
	cfg.Semantic.VerifyCorazaFP = true
	cfg.Coraza.ParanoiaLevel = 2
	reload()
	check(body, true)
}
