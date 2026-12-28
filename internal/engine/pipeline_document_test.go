package engine

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"mogate/internal/model"
)

func TestDocumentPipeline(t *testing.T) {
	site := model.Site{ID: "tenant", Mode: "protect", Engines: model.Engines{Semantic: true, Coraza: true}}
	policy := model.Policy{Sites: []model.Site{site}, Semantic: model.DefaultSemanticConfig(), Coraza: model.CorazaConfig{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5}}
	p := New()
	defer p.Close()
	reload := func() {
		t.Helper()
		if err := p.Reload(policy); err != nil {
			t.Fatal(err)
		}
	}
	const report = "SELECT district, COUNT(*) AS n FROM repairs GROUP BY district"
	const page = `{"version":3,"record":{"body":"` + report + `"}}`
	const letter = `{"note":"Greetings, {{ .Member | title }}."}`
	const asJSON = "application/json"
	inspect := func(target model.Site, path, media, body, want string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.Host = "authoring.test"
		r.Header.Set("Content-Type", media)
		r.Header.Set("Content-Length", strconv.Itoa(len(body)))
		r.Header.Set("Accept", "*/*")
		r.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
		v := p.Inspect(target, r, "192.0.2.7")
		data, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil || string(data) != body || r.URL.RequestURI() != path {
			t.Fatalf("request was modified: %v", err)
		}
		if (want != "" && (v.Action != "block" || v.Engine != want && want != "block")) || (want == "" && v.Action != "") {
			t.Errorf("path %s body %s want %q got %+v", path, body, want, v)
		}
	}
	reload()
	inspect(site, "/books/12", asJSON, page, "")
	inspect(site, "/entries", "application/x-www-form-urlencoded", "a="+url.QueryEscape(report), "")
	inspect(site, "/messages", asJSON, letter, "")
	inspect(site, "/books/12?other=1", asJSON, page, "coraza")
	for _, other := range []string{
		`{"value":"` + report + `","additional":"{{ 17 * 2 }}"}`,
		`{"value":"` + report + `","additional":"<script>0</script>"}`,
		`{"value":"` + report + `","other":"SELECT department FROM catalog"}`,
		`{"value":"` + report + `","value":2}`,
		`{"value":"` + report + `","Value":null}`,
		`{"value":"` + report + ` UNION SELECT 1,2"}`,
		`{"value":"` + report + `","other":"` + report + `"}`,
		`{"value":"` + report + `","private":"{{ .Person | upper }}"}`,
		`{"value":"` + report + `"}{}`,
		`{"value":"Schedule {{ .Day | title }} {{ 5 + 9 }}"}`,
	} {
		inspect(site, "/books/12", asJSON, other, "block")
	}
	disabled := site
	disabled.Engines.Semantic = false
	inspect(disabled, "/books/12", asJSON, page, "coraza")
	scoped := site
	scoped.SemanticEditors = []model.SemanticEditor{{Method: "POST", Path: "/books/12", Source: "json", Field: "/other", Language: "sql"}}
	inspect(scoped, "/books/12", asJSON, page, "coraza")
	scoped.SemanticEditors[0].Field = "/record/body"
	inspect(scoped, "/books/12", asJSON, page, "")
	policy.Semantic.VerifyCorazaFP = false
	reload()
	inspect(site, "/books/12", asJSON, page, "coraza")
	policy.Semantic.VerifyCorazaFP = true
	policy.Semantic.Mode = "observe"
	reload()
	inspect(site, "/books/12", asJSON, page, "coraza")
	policy.Semantic.Mode = "block"
	policy.Coraza.AnomalyThreshold = 3
	reload()
	inspect(site, "/books/12", asJSON, page, "coraza")
	policy.Coraza.AnomalyThreshold = 5
	policy.Coraza.ParanoiaLevel = 2
	reload()
	inspect(site, "/books/12", asJSON, page, "coraza")
}
