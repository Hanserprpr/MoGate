package semantic

import (
	"io"
	"strings"
	"testing"
)

func TestSummaryPageBinding(t *testing.T) {
	const inner = "SELECT centre, SUM(hours) AS effort FROM workshops GROUP BY centre"
	const named = "WITH totals AS (" + inner + ") SELECT centre, effort FROM totals ORDER BY effort DESC LIMIT 20"
	const view = "SELECT t.centre, t.effort FROM (" + inner + ") AS t ORDER BY t.effort DESC, centre LIMIT 20 OFFSET 5"
	a := New()
	for _, q := range []string{named, view,
		"with dates as (select night, count(*) as visits from arrivals where region=2 group by night) select dates.night, visits from dates order by visits desc limit 5",
		"SELECT station, seats FROM (SELECT departure AS station, SUM(capacity) AS seats FROM trains GROUP BY departure) AS summary ORDER BY seats LIMIT 3,4",
	} {
		if !summaryPage(q) || !safeSQLEditorValue(q) || VerifyAggregateReport(q) {
			t.Errorf("lost page or conflated conditional scopes %s", q)
		}
		s := form("/planning", q)
		req := s.request()
		for range 2 {
			if v := a.Detect(site, req, "", nil); v.Action != "" {
				t.Errorf("%s: %+v", q, v)
			}
		}
		body, err := io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil || string(body) != s.body {
			t.Fatal("body changed")
		}
		if got := a.Detect(site, search(q).request(), "", nil); got.Action != "block" {
			t.Errorf("query evidence lost %s", q)
		}
	}
	if pagedReport.explains("sem-sqli-case") || pagedReport.explains("sem-sqli-function") || pagedReport.explains("sem-sqli-relation") || pagedReport.explains("sem-sqli-union") {
		t.Fatal("page evidence exceeded its scope")
	}
	for _, v := range []string{
		inner, "with", "WITH a AS (", "WITH r AS (SELECT) SELECT a,b FROM r", "SELECT a, b FROM (SELECT ) AS t",
		"SELECT a, b FROM (SELECT a,b FROM sheets WHERE x > 3 ORDER BY a LIMIT 8) AS t ORDER BY a LIMIT 10",
		named + "; SELECT 1", named + " /* note */", named + " UNION SELECT 1, 2",
		strings.Replace(named, "WITH ", "WITH RECURSIVE ", 1),
		strings.Replace(named, "FROM workshops", "FROM totals", 1),
		strings.Replace(named, "FROM totals", "FROM workshops", 1),
		strings.Replace(named, "SUM(hours)", "SUM(1)", 1),
		strings.Replace(named, "SUM(hours)", "SUM(hours) OVER ()", 1),
		strings.Replace(named, "GROUP BY centre", "GROUP BY other", 1),
		strings.Replace(named, "SUM(hours)", "SUM(credential)", 1),
		strings.Replace(named, "SELECT centre, effort", "SELECT *", 1),
		strings.Replace(named, "SELECT centre, effort", "SELECT effort", 1),
		strings.Replace(named, "SELECT centre, effort", "SELECT 1, effort", 1),
		strings.Replace(named, "SELECT centre, effort", "SELECT centre, (SELECT 1), effort", 1),
		strings.Replace(named, "SELECT centre, effort", "SELECT centre, effort, effort", 1),
		strings.Replace(named, "SELECT centre, effort", "SELECT centre, effort, hours", 1),
		strings.Replace(named, "ORDER BY effort", "ORDER BY centre", 1),
		strings.Replace(named, "ORDER BY effort", "ORDER BY effort, effort", 1),
		strings.Replace(named, "ORDER BY effort", "WHERE effort = 1 ORDER BY effort", 1),
		strings.Replace(named, "centre, SUM", "centre, centre, SUM", 1),
		strings.TrimSuffix(named, " LIMIT 20"), strings.TrimSuffix(named, "20") + "0",
		strings.Replace(view, "AS t ORDER", "ORDER", 1),
		strings.Replace(view, "t.effort", "x.effort", 1),
		strings.Replace(view, "t.centre", "t.centre + 1", 1),
		strings.Replace(view, "t.centre", "t.password", 1),
		strings.Replace(view, "SUM(hours)", "SUM(CASE WHEN rating=1 THEN hours ELSE 0 END)", 1),
		strings.Replace(view, "FROM workshops", "FROM (SELECT centre, hours FROM workshops) AS w", 1),
	} {
		if summaryPage(v) {
			t.Errorf("unbound page: %s", v)
		}
	}
}
