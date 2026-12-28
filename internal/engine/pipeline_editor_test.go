package engine

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"mogate/internal/model"
)

func TestSemanticEditorPipeline(t *testing.T) {
	p := New()
	defer p.Close()
	site := model.Site{ID: "workbench", Mode: "protect", Engines: model.Engines{Semantic: true}, SemanticEditors: []model.SemanticEditor{
		{Method: "POST", Path: "/save", Source: "json", Field: "/statement", Language: "sql"},
		{Method: "POST", Path: "/save", Source: "json", Field: "/caption", Language: "template"},
	}}
	policy := model.Policy{Sites: []model.Site{site}, Semantic: model.DefaultSemanticConfig()}
	reload := func() {
		t.Helper()
		if err := p.Reload(policy); err != nil {
			t.Fatal(err)
		}
	}
	inspect := func(target model.Site, body string) model.Verdict {
		t.Helper()
		r := httptest.NewRequest("POST", "/save", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("User-Agent", "Mozilla/5.0")
		got := p.Inspect(target, r, "192.0.2.42")
		raw, err := io.ReadAll(r.Body)
		if err != nil || string(raw) != body {
			t.Fatal("changed request during inspection", err)
		}
		r.Body.Close()
		return got
	}
	const draft = `{"statement":"SELECT item FROM menu","caption":"{{ .Day | title }}"}`
	const mixed = `{"statement":"SELECT item FROM menu","caption":"{{ 6 * 9 }}"}`
	reload()
	if v := inspect(site, draft); v.Action != "" {
		t.Fatalf("declared editor: %+v", v)
	}
	other := site
	other.ID = "ordinary"
	other.SemanticEditors = nil
	if v := inspect(other, draft); v.Engine != "semantic" || v.Action != "block" {
		t.Fatalf("different site: %+v", v)
	}
	bad := policy
	badSite := site
	badSite.SemanticEditors = []model.SemanticEditor{site.SemanticEditors[0], site.SemanticEditors[0]}
	bad.Sites = []model.Site{badSite}
	if p.Reload(bad) == nil {
		t.Fatal("accepted ambiguous configuration")
	}
	if v := inspect(site, mixed); v.RuleID != "sem-ssti" || v.Action != "block" {
		t.Fatalf("retained policy: %+v", v)
	}
	policy.Semantic.Mode = "observe"
	reload()
	if v := inspect(site, mixed); v.RuleID != "sem-ssti" || v.Action != "observe" {
		t.Fatalf("observation: %+v", v)
	}
	policy.Semantic.Mode = "block"
	policy.Coraza = model.CorazaConfig{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5}
	site.Engines.Coraza = true
	policy.Sites[0] = site
	reload()
	// Editor declarations never justify overriding an independent CRS rule.
	const independent = `{"statement":"SELECT item FROM menu","caption":"{{ .Day | title }}","note":"<script>0</script>"}`
	if v := inspect(site, independent); v.Engine != "coraza" || v.Action != "block" {
		t.Fatalf("CRS: %+v", v)
	}
	if v := inspect(site, draft); v.Action != "" {
		t.Fatalf("dual engine draft: %+v", v)
	}
}
