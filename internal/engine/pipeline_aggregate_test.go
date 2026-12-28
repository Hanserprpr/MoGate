package engine

import (
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"mogate/internal/model"
)

func TestPipelineAggregateEvidence(t *testing.T) {
	site := model.Site{ID: "stationery", Mode: "protect", Engines: model.Engines{Coraza: true, Semantic: true}}
	policy := model.Policy{Sites: []model.Site{site}, Semantic: model.DefaultSemanticConfig(), Coraza: model.CorazaConfig{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5}}
	p := New()
	defer p.Close()
	reload := func() {
		t.Helper()
		if err := p.Reload(policy); err != nil {
			t.Fatal(err)
		}
	}
	reload()
	check := func(target model.Site, path, media, raw string, allow bool) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(raw))
		r.Host = "catalog.test"
		r.Header.Set("Content-Type", media)
		r.Header.Set("Content-Length", strconv.Itoa(len(raw)))
		r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/131.0")
		r.Header.Set("Accept", "application/json")
		v := p.Inspect(target, r, "192.0.2.31")
		data, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil || string(data) != raw || r.ContentLength != int64(len(raw)) || r.URL.RequestURI() != path {
			t.Fatalf("request rewrite %s: %v", media, err)
		}
		if allow && v.Action != "" || !allow && (v.Action != "block" || v.StatusCode != 403) {
			t.Errorf("%s %s allow=%t got %s/%s %s %d", path, media, allow, v.Engine, v.RuleID, v.Action, v.StatusCode)
		}
	}
	const path = "/entry/26"
	asXML := func(value string) string {
		t.Helper()
		var b strings.Builder
		b.WriteString("<doc><field>")
		if err := xml.EscapeText(&b, []byte(value)); err != nil {
			t.Fatal(err)
		}
		b.WriteString("</field></doc>")
		return b.String()
	}
	asJSON := func(value string) string {
		t.Helper()
		raw, err := json.Marshal(map[string]string{"text": value, "title": "Viewing hours"})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	const report = "SELECT depot, COUNT(*) AS n FROM transfers GROUP BY depot HAVING COUNT(*) >= 3 ORDER BY n DESC LIMIT 25"
	const split = "SELECT district, SUM(CASE WHEN band = 'D' THEN rides ELSE 0 END) AS day_rides FROM trips GROUP BY district"
	const page = "SELECT t.region, t.visits FROM (SELECT region, COUNT(*) AS visits FROM museums GROUP BY region) AS t ORDER BY visits DESC LIMIT 12"
	const jsonMedia = "application/json"
	const xmlMedia = "application/xml"
	for _, q := range []string{report, split, page} {
		check(site, path, jsonMedia, asJSON(q), true)
		check(site, path, xmlMedia, asXML(q), true)
		check(site, path, "application/x-www-form-urlencoded", "source="+url.QueryEscape(q), true)
		check(site, path+"?draft=1", jsonMedia, asJSON(q), false)
		check(site, path, jsonMedia, strings.Replace(asJSON(q), "Viewing hours", "{{ 9 * 5 }}", 1), false)
		check(site, path, jsonMedia, strings.Replace(asJSON(q), `"title"`, `"Text"`, 1), false)
	}
	// Syntax-equivalent variants are not interchangeable wire encodings.
	for _, raw := range []string{
		strings.Replace(asXML(report), "&gt;", "&#62;", 1),
		strings.Replace(asXML(report), "&gt;", "&amp;gt;", 1),
		strings.Replace(asXML(report), "<field>", "<field> ", 1),
		strings.Replace(asXML(split), "&#39;", "&apos;", 1),
		strings.Replace(asXML(split), "&#39;", "&#x27;", 1),
		strings.Replace(asXML(split), "&#39;", "'", 1),
		strings.Replace(asXML(split), "</field>", "</field><other>draft</other>", 1),
	} {
		check(site, path, xmlMedia, raw, false)
	}
	for _, v := range []string{
		strings.Replace(report, "COUNT(*) >= 3", "SUM(mileage) > 3", 1),
		strings.Replace(report, "COUNT(*) >= 3", "n > 0", 1),
		strings.Replace(split, "ELSE 0", "ELSE 1", 1),
		strings.Replace(page, "t.visits", "t.other", 1),
	} {
		check(site, path, jsonMedia, asJSON(v), false)
	}
	other := site
	other.SemanticEditors = []model.SemanticEditor{{Method: "POST", Path: path, Source: "json", Field: "/other", Language: "sql"}}
	check(other, path, jsonMedia, asJSON(report), false)
	other = site
	other.Engines.Semantic = false
	check(other, path, xmlMedia, asXML(report), false)
	policy.Semantic.VerifyCorazaFP = false
	reload()
	check(site, path, xmlMedia, asXML(report), false)
	policy.Semantic.VerifyCorazaFP = true
	policy.Semantic.Mode = "observe"
	reload()
	check(site, path, jsonMedia, asJSON(report), false)
	policy.Semantic.Mode = "block"
	policy.Coraza.ParanoiaLevel = 2
	reload()
	check(site, path, jsonMedia, asJSON(report), false)
}
