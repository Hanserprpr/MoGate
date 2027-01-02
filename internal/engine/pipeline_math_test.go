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

func TestMathPipeline(t *testing.T) {
	site := model.Site{ID: "notes", Mode: "protect", Engines: model.Engines{Coraza: true, Semantic: true}}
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
	const ip = "192.0.2.81"
	check := func(target model.Site, path, body, header string, allow bool) model.Verdict {
		t.Helper()
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Host = "school.example"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Content-Length", strconv.Itoa(len(body)))
		r.Header.Set("User-Agent", "Mozilla/5.0")
		r.Header.Set("Accept", "application/json")
		if header != "" {
			r.Header.Set("X-Note", header)
		}
		v := p.Inspect(target, r, ip)
		got, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil || string(got) != body {
			t.Fatal("changed body")
		}
		if allow && v.Action != "" || !allow && v.Action != "block" {
			t.Errorf("allow=%v got %s/%s %s for %s", allow, v.Engine, v.RuleID, v.Action, body)
		}
		return v
	}
	doc := func(text, note string) string {
		b, err := json.Marshal(map[string]any{"version": 3, "entries": []any{
			map[string]any{"kind": "student", "note": note, "attachment": nil},
			map[string]string{"kind": "explanation", "note": text},
		}})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	const path = "/v2/notebooks/17"
	const paragraph = "**向量**\n设 $B\\in\\mathbb{R}^{4\\times 4}$，有 $Bv=\\lambda v$。\n- $u_1,u_2,u_1+u_2$ 满足 $(u_1)+(u_2)-(u_1+u_2)=0$，因此线性相关。"
	disabled := site
	disabled.Engines.Semantic = false
	long := strings.Repeat("推导过程。", 100) + paragraph
	for _, text := range []string{
		long, paragraph,
		"展开 $(x+y)^2=x^2+2xy+y^2$。", "Solve $(a-b)(a+b)=0$.",
		"$$(2+3)\\times 4=20$$", "令 $(p_{12}+q_3)/2=r$，再求 $(r-1)^2$。",
	} {
		body := doc(text, "如何推导？")
		if v := check(disabled, path, body, "", false); v.RuleID != "932130" {
			t.Errorf("expected 932130, got %s", v.RuleID)
		}
		check(site, path, body, "", true)
	}
	body := doc(paragraph, "下一步呢？")
	check(site, path+"?rev=1", body, "", false)
	check(site, path, body, "SELECT price FROM inventory", false)
	check(site, path, body, "$(customTask)", false)
	for _, bad := range []string{
		"$(customTask)$", "$(id)+1$", "$(x+y)", "$(x+y)]$", "$$(x+y)$",
		"$(x+y)+$", "$(x+y)$(task)", "$(x+y)$ $(customTask)$",
		"$(x+y)$ and `task`", "$(x+y)$ <script>sample</script>",
		long + " $(customTask)", paragraph + " SELECT price FROM inventory",
	} {
		check(site, path, doc(bad, ""), "", false)
	}
	for _, other := range []string{"$(customTask)", "SELECT price FROM inventory", "1 OR 2=2", "{{7*7}}", "$(b+c)$"} {
		check(site, path, doc(paragraph, other), "", false)
	}
	for _, bad := range []string{
		`{"a":"$(p+q)$","a":0}`, `{"a":"$(p+q)$","A":"ok"}`,
		`{"a.b":"$(p+q)$"}`, `{"token":"$(p+q)$"}`, `{"a":"$(p+q)$","b":"\u0078"}`,
	} {
		check(site, path, bad, "", false)
	}
	scoped := site
	scoped.SemanticEditors = []model.SemanticEditor{{Method: "POST", Path: path, Source: "json", Field: "/draft", Language: "sql"}}
	check(scoped, path, body, "", false)
	for _, change := range []func(*model.Policy){
		func(c *model.Policy) { c.Semantic.VerifyCorazaFP = false },
		func(c *model.Policy) { c.Semantic.Mode = "observe" },
		func(c *model.Policy) { c.Semantic.CmdI = false },
		func(c *model.Policy) { c.Coraza.ParanoiaLevel = 2 },
		func(c *model.Policy) { c.Coraza.AnomalyThreshold = 4 },
		func(c *model.Policy) {
			c.Presets = []model.Preset{{Enabled: true, Paths: []string{path}, ExcludedRules: []string{"941320"}}}
		},
	} {
		cfg := policy
		change(&cfg)
		reload(cfg)
		check(site, path, body, "", false)
	}
	reload(policy)
	large := site
	large.CRSOverride = model.CRSOverride{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5, BodyLimitKiB: 32768}
	large.SmartBan = true
	for range 7 {
		check(large, "/discussions", body, "", true)
	}
	if p.Smart.Check(large.ID, ip).Action != "" {
		t.Fatal("math caused a ban")
	}
	// Scored blocks still work after a successful review, for the same
	// IP, site and endpoint. Four real blocks must not reach five.
	for i := 1; i <= 5; i++ {
		v := check(large, "/discussions", doc("$(customTask)", strconv.Itoa(i)), "", false)
		if v.RuleID != "932130" || (p.Smart.Check(large.ID, ip).Action == "block") != (i == 5) {
			t.Fatalf("unexpected enforcement after %d blocked requests: %s", i, v.RuleID)
		}
	}
}
