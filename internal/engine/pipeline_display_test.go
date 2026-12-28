package engine

import (
	"encoding/json"
	"encoding/xml"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"mogate/internal/model"
)

func TestPipelineDisplayEvidence(t *testing.T) {
	const path = "/reports/brief"
	const draft = `The total for {{ .region }} is {{ printf "%.2f" .stats.amount }}.`
	const jsonType = "application/json"
	const xmlType = "application/xml"
	site := model.Site{ID: "reports", Mode: "protect", Engines: model.Engines{Semantic: true, Coraza: true}}
	policy := model.Policy{Sites: []model.Site{site}, Semantic: model.DefaultSemanticConfig(),
		Coraza: model.CorazaConfig{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5}}
	p := New()
	defer p.Close()
	reload := func(config model.Policy) {
		t.Helper()
		if err := p.Reload(config); err != nil {
			t.Fatal(err)
		}
	}
	check := func(target model.Site, uri, media, raw, note string, allow bool) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, uri, strings.NewReader(raw))
		r.Host = "reports.test"
		r.Header.Set("Content-Type", media)
		r.Header.Set("Content-Length", strconv.Itoa(len(raw)))
		r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/131.0")
		r.Header.Set("Accept", "application/json")
		if note != "" {
			r.Header.Set("X-Note", note)
		}
		v := p.Inspect(target, r, "192.0.2.21")
		got, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil || string(got) != raw || r.ContentLength != int64(len(raw)) ||
			r.Header.Get("X-Note") != note || r.URL.RequestURI() != uri {
			t.Fatal("request changed after review", err)
		}
		if allow && v.Action != "" || !allow && (v.Action != "block" || v.StatusCode != 403) {
			t.Errorf("%s %s want allow=%t, got %s/%s %s %d", uri, media, allow, v.Engine, v.RuleID, v.Action, v.StatusCode)
		}
	}
	raw, err := json.Marshal(map[string]string{"brief": draft})
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	var xmlBody, parts strings.Builder
	xmlBody.WriteString("<card><brief>")
	if err := xml.EscapeText(&xmlBody, []byte(draft)); err != nil {
		t.Fatal(err)
	}
	xmlBody.WriteString("</brief></card>")
	w := multipart.NewWriter(&parts)
	if err := w.WriteField("brief", draft); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	reload(policy)
	const extra = "{{ 8 + 7 }}"
	const optional = "{{ if .show.hall }}The next concert is in {{ .show.hall }}.{{ else }}The venue will be announced.{{ end }}"
	opt := "brief=" + url.QueryEscape(optional)
	const formType = "application/x-www-form-urlencoded"
	check(site, path, formType, opt, "", true)
	check(site, path, formType, opt, extra, false)
	check(site, path, formType, strings.Replace(opt, ".show.hall", ".show.start", 1), "", false)
	check(site, path+"?x=1", formType, opt, "", false)
	for _, item := range []struct{ media, text string }{
		{jsonType, body},
		{xmlType, xmlBody.String()},
		{xmlType, "<card><brief>" + draft + "</brief></card>"},
		{formType, "brief=" + url.QueryEscape(draft)},
		{w.FormDataContentType(), parts.String()},
	} {
		check(site, path, item.media, item.text, "", true)
		check(site, path, item.media, item.text, extra, false)
		check(site, path+"?draft=1", item.media, item.text, "", false)
	}
	check(site, path, xmlType, strings.Replace(xmlBody.String(), "&#34;", "&quot;", 1), "", false)
	check(site, path, jsonType, strings.TrimSuffix(body, "}")+`,"side":"`+extra+`"}`, "", false)
	check(site, path, jsonType, strings.Replace(body, ".stats.amount", ".stats.token", 1), "", false)
	check(site, path, jsonType, strings.Replace(body, "%.2f", "%s", 1), "", false)
	other := site
	other.Engines.Semantic = false
	check(other, path, jsonType, body, "", false)
	other = site
	other.SemanticEditors = []model.SemanticEditor{{Method: "POST", Path: path, Source: "json", Field: "/other", Language: "sql"}}
	check(other, path, jsonType, body, "", false)
	for _, change := range []func(*model.Policy){
		func(c *model.Policy) { c.Semantic.VerifyCorazaFP = false },
		func(c *model.Policy) { c.Semantic.Mode = "observe" },
		func(c *model.Policy) { c.Semantic.CmdI = false },
		func(c *model.Policy) { c.Coraza.ParanoiaLevel = 2 },
		func(c *model.Policy) { c.Coraza.AnomalyThreshold = 7 },
		func(c *model.Policy) {
			c.Presets = []model.Preset{{Enabled: true, Paths: []string{path}, ExcludedRules: []string{"941320"}}}
		},
	} {
		c := policy
		change(&c)
		reload(c)
		check(site, path, jsonType, body, "", false)
	}
	reload(policy)
	check(site, path, jsonType, body, "", true)
}
