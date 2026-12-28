package coraza

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"mogate/internal/engine/semantic"
	"mogate/internal/model"
)

func TestDocumentPresetExclusions(t *testing.T) {
	var a Adapter
	// Even an unrelated exclusion means the transaction is incomplete.
	presets := []model.Preset{
		{Enabled: true, SiteID: "one", Paths: []string{"/draft/"}, ExcludedRules: []string{"941320"}},
		{Enabled: true, Paths: []string{"/empty"}},
		{Enabled: true, Paths: []string{"/invalid"}, ExcludedRules: []string{"invalid"}},
	}
	if err := a.ReloadPolicy(model.Policy{Coraza: config, Presets: presets}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		siteID, path string
		review       bool
	}{
		{"one", "/draft", false},
		{"one", "/draft/item", false},
		{"two", "/draft", true},
		{"one", "/drafts", true},
		{"one", "/empty", true},
		{"one", "/invalid", true},
	} {
		target := site
		target.ID, target.Engines.Semantic = tc.siteID, true
		r := documentRequest("application/json", `{"note":"`+documentReport+`"}`)
		r.URL.Path, r.RequestURI = tc.path, tc.path
		called := false
		a.SetDocumentVerifier(func(model.Site, *http.Request, []DocumentMatch) bool {
			called = true
			return true
		})
		v := a.Detect(target, r, client, nil)
		if called != tc.review || tc.review && v.Action != "" || !tc.review && v.Action != "block" {
			t.Errorf("%s %s: review=%t action=%s", tc.siteID, tc.path, called, v.Action)
		}
	}
}

func TestDocumentAggregateEvidence(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	target := site
	target.Engines.Semantic = true
	sem := semantic.New()
	const report = "SELECT district, SUM(CASE WHEN band = 'D' THEN rides ELSE 0 END) AS day_rides FROM trips GROUP BY district"
	const jsonBody = `{"note":"` + report + `"}`
	xmlBody := "<doc><note>" + strings.ReplaceAll(report, "'", "&#39;") + "</note></doc>"
	const jsonMedia, xmlMedia = "application/json", "application/xml"
	var aggregate, verify int
	checks := DocumentChecks{
		CanonicalXML: true,
		Aggregate: func(value string) bool {
			aggregate++
			return semantic.VerifyAggregateReport(value)
		},
		Verify: func(s model.Site, r *http.Request, matches []DocumentMatch) bool {
			verify++
			if len(matches) != 2 || matches[0].ID != 942100 || matches[1].ID != 942230 {
				t.Fatal("missing aggregate contributions")
			}
			m := matches[0]
			if m.Value != report || matches[1].Value != report || matches[1].XML != m.XML || matches[1].Key != m.Key {
				t.Fatal("inconsistent aggregate attribution")
			}
			if m.XML {
				return sem.VerifyCorazaXMLDocument(s, r, m.Key, m.Value)
			}
			return sem.VerifyCorazaDocument(s, r, m.Key, m.Value)
		},
	}
	check := func(media, body string, wantAggregate, wantVerify int, action string) model.Verdict {
		t.Helper()
		aggregate, verify = 0, 0
		a.SetDocumentChecks(checks)
		r := documentRequest(media, body)
		v := a.Detect(target, r, client, nil)
		if aggregate != wantAggregate || verify != wantVerify || v.Action != action {
			t.Errorf("aggregate=%d verify=%d action=%s", aggregate, verify, v.Action)
		}
		if b, err := io.ReadAll(r.Body); err != nil || string(b) != body {
			t.Fatal("request replay changed")
		}
		return v
	}
	check(jsonMedia, jsonBody, 1, 1, "")
	check(xmlMedia, xmlBody, 1, 1, "")
	check(xmlMedia, strings.ReplaceAll(xmlBody, "&#39;", "&apos;"), 0, 0, "block")
	check(xmlMedia, strings.Replace(xmlBody, "&#39;", "'", 1), 0, 0, "block")
	check(xmlMedia, strings.Replace(xmlBody, "</doc>", "<title>Draft</title></doc>", 1), 0, 0, "block")
	// A valid aggregate still needs an independent, non-private binding.
	private := strings.ReplaceAll(xmlBody, "note", "token")
	if v := check(xmlMedia, private, 1, 1, "block"); v.MatchedPayload != "[redacted]" {
		t.Error("private XML value was not redacted")
	}
	checks.CanonicalXML = false
	check(xmlMedia, xmlBody, 0, 0, "block")
	checks.Aggregate = func(string) bool { aggregate++; return false }
	check(jsonMedia, jsonBody, 1, 0, "block")
	checks.Aggregate = nil
	check(jsonMedia, jsonBody, 0, 0, "block")
}
