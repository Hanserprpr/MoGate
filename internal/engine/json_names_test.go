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
	for _, limit := range []int{0, 32768} {
		t.Run(strconv.Itoa(limit), func(t *testing.T) { testProjectedJSONNames(t, limit) })
	}
}

func testProjectedJSONNames(t *testing.T, bodyLimit int) {
	p := New()
	defer p.Close()
	cfg := model.Policy{Semantic: model.DefaultSemanticConfig(), Coraza: model.CorazaConfig{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5}}
	site := model.Site{Mode: "protect", ID: "local", Engines: model.Engines{Coraza: true, Semantic: true}}
	if bodyLimit != 0 {
		site.CRSOverride = model.CRSOverride{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5, BodyLimitKiB: bodyLimit}
	}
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
			t.Errorf("expected block=%t got %q %s for %s", block, v.Action, v.RuleID, body)
		}
		if b, err := io.ReadAll(r.Body); err != nil || string(b) != body {
			t.Error("non-identical replay")
		}
	}
	check(body, false)
	check("["+body+",null]", false)
	check(strings.Replace(body, key, "/data/पाठ/计划", 1), false)
	for _, extra := range []string{
		`"array":[1]`, `"optional":null`,
		`"rows":[null,false,true,2.30e-5,{},[],["春季",{"tags":[]}]]`,
		`"info":"{\"labels\":[\"春季\",null],\"enabled\":true}"`,
		`"info":"[{\"year\":2026},{}]"`,
		`"empty":[],"arr":[{},[]]`,
	} {
		check(strings.Replace(body, `"page":1`, extra, 1), false)
	}
	for _, extra := range []string{
		`"q":"1 OR 2=2"`, `"x":"<script>alert(1)</script>"`, `"a":"sync/*"`, `"a":"/*"`,
		`"a":1,"A":2`, `"a":1,"a":2`, `"a.b":1,"a":{"b":1}`,
		`"nested":{"other/*":1}`, `"x":"\u0041"`,
		`"array":[null,{"q":"1 OR 2=2"}]`, `"array":[["<script>alert(1)</script>"]]`,
		`"items":[{"a":1,"A":1}]`, `"a.0":null,"a":[null]`, `"a.0":1,"a":[{}]`,
		`"items":[{"other/*":null}]`, `"info":"{\"q\":\"1 OR 2=2\"}"`,
		`"info":"{\"a\":[],\"a\":[]}"`, `"info":"{\"a\":true} {}"`,
		`"info":"{\"a\":true"`, `"info":"x\"y"`, `"info":"{\"a\":[\"<script>alert(1)</script>\"]}"`,
		`"info":"{\"a\":[\"; echo mogate\"]}"`, `"info":"{\"q\":\"%2F%2A\"}"`,
		`"info":"{\"a.b\":1,\"a\":{\"b\":1}}"`,
		`"info":"{\"links\":[\"../draft\"]}"`, `"info":"[{\"link\":\"%2e%2e/draft\"}]"`,
		`"info":"{\"links\":[\"../\"]}"`, `"links":[{"href":"../draft"}]`,
	} {
		check(strings.Replace(body, `"page":1`, extra, 1), true)
	}
	check(strings.Replace(body, key, "/data/*", 1), true)
	check(strings.Replace(body, `"春季"`, `"`+strings.Repeat("a", 17<<10)+`"`, 1), true)
	site.Engines.Semantic = false
	check(body, true)
	site.Engines.Semantic = true
	cfg.Semantic.VerifyCorazaFP = false
	reload()
	check(body, true)
	cfg.Semantic.VerifyCorazaFP = true
	cfg.Coraza.ParanoiaLevel = 2
	site.CRSOverride.ParanoiaLevel = 2
	reload()
	check(body, true)
}

func TestProjectedJSONNamesOverrideEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*model.Policy, *model.Site)
	}{
		{"site group exclusion", func(_ *model.Policy, s *model.Site) { s.CRSOverride.DisabledGroups = []string{"java"} }},
		{"global group exclusion", func(p *model.Policy, _ *model.Site) { p.Groups = []model.CorazaGroup{{ID: "java", Enabled: false}} }},
		{"different threshold", func(_ *model.Policy, s *model.Site) { s.CRSOverride.AnomalyThreshold = 1 }},
		{"merged HTTP site", func(_ *model.Policy, s *model.Site) { s.MergedPlain = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := New()
			defer p.Close()
			cfg := model.Policy{Semantic: model.DefaultSemanticConfig(), Coraza: model.CorazaConfig{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5}}
			site := model.Site{Mode: "protect", ID: "local", Engines: model.Engines{Coraza: true, Semantic: true}, CRSOverride: model.CRSOverride{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5, BodyLimitKiB: 32768}}
			tc.change(&cfg, &site)
			if err := p.Reload(cfg); err != nil {
				t.Fatal(err)
			}
			const body = `{"folders":{"/data/个人开发/计划":{"title":"春季"}},"page":1}`
			r := httptest.NewRequest("POST", "/catalog", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Content-Length", strconv.Itoa(len(body)))
			v := p.Inspect(site, r, "192.0.2.10")
			if v.Action != "block" || v.StatusCode != 403 || v.RuleID != "942100" {
				t.Fatalf("unexpected verdict %+v", v)
			}
			if b, err := io.ReadAll(r.Body); err != nil || string(b) != body {
				t.Fatal("non-identical replay")
			}
		})
	}
}
