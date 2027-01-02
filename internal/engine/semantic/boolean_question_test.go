package semantic

import (
	"net/http/httptest"
	"strings"
	"testing"

	"mogate/internal/model"
)

func TestBooleanQuestionReviewScope(t *testing.T) {
	const body = `{"messages":[{"text":"Determine whether the statement is True or False. Explain."}]}`
	cfg := model.DefaultSemanticConfig()
	site := model.Site{Mode: "protect", Engines: model.Engines{Semantic: true}}
	check := func(c model.SemanticConfig, site model.Site, except func(string) bool, action string) {
		t.Helper()
		r := httptest.NewRequest("POST", "/questions", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		v := detect(c, site, r, except, site.SemanticEditors)
		if v.Action != action || (action != "" && v.RuleID != "sem-sqli-tautology") {
			t.Fatalf("want %q got %q %q", action, v.Action, v.RuleID)
		}
	}
	check(cfg, site, nil, "")
	check(cfg, site, func(string) bool { return false }, "block")
	observe := cfg
	observe.Mode = "observe"
	check(observe, site, nil, "observe")
	partial := cfg
	partial.CmdI = false
	check(partial, site, nil, "block")
	site.SemanticEditors = []model.SemanticEditor{{Method: "POST", Path: "/other", Source: "json", Field: "/note", Language: "sql"}}
	check(cfg, site, nil, "block")
}
