package engine

import (
	"mogate/internal/model"
	"net/http/httptest"
	"testing"
)

func TestCustomExactBindings(t *testing.T) {
	rule := model.CustomRule{ID: "origin", Enabled: true, Logic: "AND", Action: "block", Conditions: []model.Condition{{Field: "method", Operator: "eq", Value: "GET"}}, ExcludedBindings: []model.RuleBinding{{SiteID: "one", Domain: "app.test"}}}
	d, err := new(snapshot).compileCustom([]model.CustomRule{rule})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id, domain, host string
		skip             bool
	}{
		{"one", "app.test", "app.test", true}, {"one", "app.test", "APP.TEST:443", true}, {"one", "app.test", "app.test:88", false}, {"two", "app.test", "app.test", false}, {"one", "forum.test", "app.test", false}, {"one", "app.test", "forum.test", false}, {"one", "app.test", "app.test.other", false}, {"one", "*.test", "app.test", false}} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Host = tc.host
		v := d.Detect(model.Site{ID: tc.id, Domains: []string{tc.domain}, ListenPort: 443}, r, "", nil)
		if (v.Action == "block") == tc.skip {
			t.Fatal(tc, v)
		}
	}
	rule.ExcludedBindings[0].Domain = "*.test"
	if ValidateCustom(rule) == nil {
		t.Fatal("wildcard accepted")
	}
}
