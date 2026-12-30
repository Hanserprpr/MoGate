package engine

import (
	"encoding/json"
	"io"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"mogate/internal/model"
)

func TestProgramPipeline(t *testing.T) {
	const code = "int absVal(int n) { if(n<0){return -n;} return n; }"
	site := model.Site{ID: "lab", Mode: "protect", Engines: model.Engines{Semantic: true, Coraza: true}}
	policy := model.Policy{Sites: []model.Site{site}, Semantic: model.DefaultSemanticConfig(),
		Coraza: model.CorazaConfig{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5}}
	p := New()
	defer p.Close()
	reload := func(cfg model.Policy) {
		t.Helper()
		if err := p.Reload(cfg); err != nil {
			t.Fatal(err)
		}
	}
	reload(policy)
	check := func(target model.Site, method, path, body, note string, allow bool) {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = "lab.example"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Content-Length", strconv.Itoa(len(body)))
		r.Header.Set("User-Agent", "Mozilla/5.0")
		r.Header.Set("Accept", "application/json")
		if note != "" {
			r.Header.Set("X-Note", note)
		}
		v := p.Inspect(target, r, "192.0.2.24")
		got, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil || string(got) != body || r.RequestURI != path || r.Header.Get("X-Note") != note {
			t.Fatal("changed request")
		}
		if allow && v.Action != "" || !allow && v.Action != "block" {
			t.Errorf("allow=%v got %s/%s %s for %s", allow, v.Engine, v.RuleID, v.Action, body)
		}
	}
	const path = "/v1/projects/135/revisions"
	page := func(source, other string) string {
		b, err := json.Marshal(map[string]any{"sections": []any{map[string]any{"7": []string{source}}}, "context": other, "revision": 2})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	disabled := site
	disabled.Engines.Semantic = false
	for _, src := range []string{code,
		"function maximum(a,b) { if(a>b){ return a; } else { return b; } }",
		"public static int larger(int a, int b) { if(a>b) return a; return b; }",
		"int count(int n) {int k = 0; for(int i=0;i<n;i++){if(i>2){k++;}} return k;}",
		"// accumulate input\n#include <vector>\nusing namespace std;\nint total(vector<int>& data) { int sum = 0; for(auto x : data) { if(x>0) {sum = sum + x;} } return sum; }",
	} {
		body := page(src, "Lesson 2")
		check(disabled, "POST", path, body, "", false)
		check(site, "POST", path, body, "", true)
	}
	body := page(code, "练习一")
	check(site, "PUT", "/docs", body, "", true)
	check(site, "PATCH", "/items", body, "", true)
	check(site, "POST", path+"?rev=1", body, "", false)
	check(site, "POST", path, body, "SELECT price FROM inventory", false)
	for _, other := range []string{"SELECT price FROM inventory", "1 OR 2=2", "CASE WHEN a>b THEN x ELSE y END", "{{ 7*7 }}", "<script>sample</script>", "1%20OR%202%3D2", code, "unexpected("} {
		check(site, "POST", path, page(code, other), "", false)
	}
	for _, bad := range []string{
		code + " SELECT item FROM stock", code + " /* note */", strings.TrimSuffix(code, "}"),
		"if(n<0){return -n;}", "int larger(int n) { if(unknown>n) return n; return n; }",
		"int clamp(int n) { if(n<0) return 0; return n; }", // independent NoSQL signal
	} {
		check(site, "POST", path, page(bad, ""), "", false)
	}
	for _, bad := range []string{
		`{"code":"` + code + `","code":1}`, `{"code":"` + code + `","Code":1}`,
		`{"block.0":"` + code + `"}`, `{"token":"` + code + `"}`, `{"a":"` + code + `","b":{},"B":[]}`,
		`{"a":"` + code + `","meta":"` + strings.Repeat("a", 257) + `"}`,
	} {
		check(site, "POST", path, bad, "", false)
	}
	scoped := site
	scoped.SemanticEditors = []model.SemanticEditor{{Method: "POST", Path: path, Source: "json", Field: "/draft", Language: "sql"}}
	check(scoped, "POST", path, body, "", false)
	for _, change := range []func(*model.Policy){
		func(c *model.Policy) { c.Semantic.VerifyCorazaFP = false },
		func(c *model.Policy) { c.Semantic.Mode = "observe" },
		func(c *model.Policy) { c.Semantic.SQLi = false },
		func(c *model.Policy) { c.Coraza.ParanoiaLevel = 2 },
		func(c *model.Policy) { c.Coraza.AnomalyThreshold = 3 },
		func(c *model.Policy) {
			c.Presets = []model.Preset{{Enabled: true, Paths: []string{path}, ExcludedRules: []string{"941320"}}}
		},
	} {
		cfg := policy
		change(&cfg)
		reload(cfg)
		check(site, "POST", path, body, "", false)
	}
}
