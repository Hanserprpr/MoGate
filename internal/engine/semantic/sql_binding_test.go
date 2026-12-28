package semantic

import (
	"io"
	"strings"
	"testing"

	"mogate/internal/model"
)

func TestParameterInFilterGroup(t *testing.T) {
	const pattern = "SELECT crew, COUNT(*) AS visits FROM outings WHERE (season = ? AND (tour_code = ?)) GROUP BY crew HAVING COUNT(*) >= 3 ORDER BY visits DESC LIMIT 12 OFFSET 4"
	a := New()
	for _, query := range []string{pattern, strings.Replace(strings.Replace(pattern, "?", ":year", 1), "?", ":route", 1)} {
		if !safeSQLDocument(query) || !VerifyAggregateReport(query) {
			t.Errorf("missing report evidence: %s", query)
		}
		for _, v := range []sample{
			form("/teams", query), jsonPost("/notes", `{"plan":"`+query+`"}`),
			post("/time", "application/xml", "<box><plot>"+query+"</plot></box>"),
		} {
			req := v.request()
			if verdict := a.Detect(site, req, "", nil); verdict.Action != "" {
				t.Errorf("%s: %+v", v.contentType, verdict)
			}
			body, err := io.ReadAll(req.Body)
			req.Body.Close()
			if err != nil || string(body) != v.body {
				t.Fatal("body changed")
			}
		}
		if v := a.Detect(site, search(query).request(), "", nil); v.Action != "block" {
			t.Errorf("parameterized query signal lost: %+v", v)
		}
		observer := New()
		opts := model.DefaultSemanticConfig()
		opts.Mode = "observe"
		if err := observer.Reload(opts); err != nil {
			t.Fatal(err)
		}
		if v := observer.Detect(site, form("/teams", query).request(), "", nil); v.Action != "observe" || v.RuleID == "" {
			t.Fatalf("missing observation %+v", v)
		}
	}
	for _, bad := range []string{
		strings.Replace(pattern, "? AND", "? OR", 1),
		strings.Replace(pattern, "? AND", ":year AND", 1),
		strings.Replace(pattern, "? AND", "? + 2 AND", 1),
		strings.Replace(pattern, "?))", "?)))", 1),
		strings.Replace(pattern, "?))", "?2))", 1),
		strings.Replace(pattern, "?))", ":))", 1),
		strings.Replace(pattern, "?))", "?)) /* extra */", 1),
	} {
		if safeSQLDocument(bad) || a.Detect(site, form("/teams", bad).request(), "", nil).Action != "block" {
			t.Errorf("unexpected parameter evidence: %s", bad)
		}
	}
}
