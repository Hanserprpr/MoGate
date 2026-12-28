package semantic

import (
	"io"
	"strings"
	"testing"

	"mogate/internal/model"
)

func TestCategoryReport(t *testing.T) {
	const aggregate = "SUM(CASE WHEN fare = 'student' THEN tickets ELSE 0 END)"
	const report = "SELECT route, " + aggregate + " AS concessions FROM journeys GROUP BY route"
	a := New()
	for _, q := range []string{
		report, strings.Replace(report, "THEN tickets", "THEN 1", 1),
		"SELECT day, sum(case when grade = 3 then weight else 0 end) as weight_sum FROM entries GROUP BY day ORDER BY day",
		"SELECT r.area, SUM(CASE WHEN d.kind = 'N' THEN d.units ELSE 0 END) AS volume FROM regions r JOIN details d ON r.id = d.region GROUP BY r.area",
	} {
		if !VerifyAggregateReport(q) || !safeSQLEditorValue(q) {
			t.Errorf("lost structured category total %s", q)
		}
		r := form("/scenes", q).request()
		for range 2 {
			if v := a.Detect(site, r, "", nil); v.Action != "" {
				t.Errorf("category total blocked %s %s", v.RuleID, q)
			}
		}
		b, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil || string(b) != form("/scenes", q).body {
			t.Fatal("body replay")
		}
		c := model.DefaultSemanticConfig()
		c.Mode = "observe"
		o := New()
		if err := o.Reload(c); err != nil {
			t.Fatal(err)
		}
		if v := o.Detect(site, form("/scenes", q).request(), "", nil); v.RuleID == "" || v.Action != "observe" {
			t.Errorf("raw evidence missing %s", q)
		}
		if v := a.Detect(site, search(q).request(), "", nil); v.Action != "block" {
			t.Errorf("unexpected review in query string")
		}
	}
	for _, v := range []string{
		aggregate, "SELECT " + aggregate + " FROM journeys",
		strings.Replace(report, " AS concessions", "", 1),
		strings.Replace(report, "GROUP BY route", "", 1),
		strings.Replace(report, "GROUP BY route", "GROUP BY day", 1),
		strings.Replace(report, "THEN tickets", "THEN fare", 1),
		strings.Replace(report, "THEN tickets", "THEN 4", 1),
		strings.Replace(report, "THEN tickets", "THEN tickets * 3", 1),
		strings.Replace(report, "ELSE 0", "ELSE 2", 1),
		strings.Replace(report, "ELSE 0", "WHEN fare='return' THEN 1 ELSE 0", 1),
		strings.Replace(report, "fare =", "fare >", 1),
		strings.Replace(report, "fare =", "wrong.fare =", 1),
		strings.Replace(report, "fare =", "'adult' =", 1),
		strings.Replace(report, "'student'", "another", 1),
		strings.Replace(report, "'student'", "?", 1),
		strings.Replace(report, "'student'", "'x' OR 1=1", 1),
		strings.Replace(report, "'student'", "(SELECT type FROM labels)", 1),
		report + "; SELECT 1", report + " /* note */",
	} {
		if VerifyAggregateReport(v) || safeSQLDocument(v) || safeSQLEditorValue(v) {
			t.Errorf("unproved category total %s", v)
		}
	}
	for _, q := range []string{
		"SELECT department, SUM(balance) AS total FROM open_items GROUP BY department",
		"SELECT department, SUM(balance) AS total FROM open_items WHERE label='HAVING' GROUP BY department",
		"SELECT department, COUNT(*) AS total FROM items GROUP BY department HAVING 1=1",
		"SELECT department, COUNT(*) AS total FROM items GROUP BY department HAVING other > 0",
		"SELECT district, SUM(secret) AS total FROM ledger GROUP BY district HAVING total > 8",
	} {
		if VerifyAggregateReport(q) {
			t.Errorf("unrelated evidence %s", q)
		}
	}
}
