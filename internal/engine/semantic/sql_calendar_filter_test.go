package semantic

import (
	"encoding/json"
	"io"
	"strings"
	"testing"
)

const calendarFilterReport = "SELECT route, COUNT(*) AS trips FROM journeys WHERE started BETWEEN DATE '2000-02-29' AND DATE '2000-03-01' GROUP BY route"

func TestSQLCalendarFilter(t *testing.T) {
	for _, op := range []string{"=", "!=", "<>", "<", "<=", ">", ">="} {
		q := "SELECT route, started FROM journeys WHERE started " + op + " dAtE '2024-02-29' ORDER BY started LIMIT 4"
		if !safeSQLDocument(q) || !safeSQLEditorValue(q) {
			t.Errorf("missing date comparison %q", q)
		}
	}
	for _, q := range []string{
		calendarFilterReport,
		"SELECT route, started FROM journeys WHERE (started >= DATE '0001-01-01' AND started < DATE '9999-12-31') ORDER BY route LIMIT 4",
		"SELECT DATE(stamp) AS period, SUM(hours) AS total FROM logs WHERE stamp BETWEEN DATE '2024-02-29' AND DATE '2024-02-29' AND active IS TRUE GROUP BY DATE(stamp)",
		"SELECT a.town, b.line FROM towns a JOIN stops b ON b.area=a.id WHERE b.opened <= DATE '2024-06-30'",
		"SELECT [town], [line] FROM [stops] WHERE [opened] = DATE '2025-04-30' ORDER BY [line] LIMIT 3",
	} {
		var s scan
		s.sql(q)
		if s.best.RuleID != "sem-sqli-select" || reportKind(q) != reportDocument || !safeSQLEditorValue(q) {
			t.Errorf("lost ordinary detection or report evidence %q: %+v", q, s.best)
		}
	}
}

func TestSQLCalendarFilterBoundaries(t *testing.T) {
	reject := func(q string) {
		t.Helper()
		if safeSQLDocument(q) || safeSQLEditorValue(q) || reportKind(q) != noEditor {
			t.Errorf("unexpected date evidence %q", q)
		}
	}
	const start = "SELECT route, COUNT(*) AS trips FROM journeys WHERE "
	const end = " GROUP BY route"
	for _, date := range []string{
		"", "0000-01-01", "1900-02-29", "2100-02-29", "2023-02-29", "2024-04-31",
		"2024-00-01", "2024-13-01", "2024-01-00", "2024-12-32", "2024-2-09", "2024-02-9",
		"24-02-09", "10000-01-01", "2024-02-09 ", " 2024-02-09", "2024-02-09 00:00:00",
		"20240209", "2024/02/09", "2024-02-09Z", "yesterday",
	} {
		reject(start + "started = DATE '" + date + "'" + end)
		reject(start + "started BETWEEN DATE '0001-01-01' AND DATE '" + date + "'" + end)
	}
	for _, predicate := range []string{
		"started BETWEEN DATE '2000-03-01' AND DATE '2000-02-29'",
		"started BETWEEN '2000-02-29' AND DATE '2000-03-01'",
		"started BETWEEN DATE '2000-02-29' AND '2000-03-01'",
		"started BETWEEN DATE '2000-02-29' AND 9", "started BETWEEN DATE '2000-02-29' AND DATE",
		"started IS DATE '2025-01-01'", "started IN (DATE '2025-01-01')", "started = DATE",
		"started = CURRENT_DATE", "started = DATE('2025-01-01')", "started = DATE '2025-01-01' + 1",
		"started = DATE '2025-01-01' AND seats = ?", "seats = :n AND started = DATE '2025-01-01'",
		"other.started = DATE '2025-01-01'", "DATE(started) = DATE '2025-01-01'",
		"DATE '2025-01-01' = DATE '2025-01-01'", "started = DATE '2025-01-01' OR active IS TRUE",
	} {
		reject(start + predicate + end)
	}
	for _, q := range []string{
		calendarFilterReport + " HAVING trips >= DATE '2000-01-01'",
		"SELECT route, started FROM journeys WHERE started = DATE '2020-12-01' ORDER BY route",
		"SELECT route, trips FROM (" + calendarFilterReport + ") AS j ORDER BY trips LIMIT 3",
		"WITH j AS (" + calendarFilterReport + ") SELECT route, trips FROM j ORDER BY trips LIMIT 3",
		"SELECT [town], [line] FROM [stops] WHERE opened = DATE '2025-04-30' ORDER BY [line] LIMIT 3",
	} {
		reject(q)
	}
}

func TestSQLCalendarFilterRequestScope(t *testing.T) {
	a := New()
	dual := site
	dual.Engines.Coraza = true
	observe := dual
	observe.Mode = "observe"
	const q = calendarFilterReport
	raw, err := json.Marshal(map[string]string{"table": q, "title": "Weekly"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		req sample
		key string
	}{
		{form("/draft", q), "content"},
		{jsonPost("/charts", string(raw)), "json.table"},
	} {
		r := tc.req.request()
		if v := a.Detect(dual, r, "", nil); v.Action != "" || !a.VerifyCorazaDocument(dual, r, tc.key, q) ||
			a.VerifyCorazaDocument(dual, r, "json.title", q) {
			t.Errorf("date field not resolved %s: %+v", tc.key, v)
		}
		if v := a.Detect(observe, r, "", nil); v.RuleID != "sem-sqli-select" {
			t.Errorf("missing observation %s: %+v", tc.key, v)
		}
		data, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil || string(data) != tc.req.body {
			t.Fatal("body replay changed", err)
		}
	}
	for _, req := range []sample{
		search(q), form("/draft", strings.Replace(q, "2000-02-29", "1900-02-29", 1)),
		jsonPost("/charts", string(raw)).with("X-Other", "SELECT zone FROM districts"),
		jsonPost("/charts", strings.Replace(string(raw), "Weekly", "{{ 3 + 4 }}", 1)),
	} {
		r := req.request()
		if v := a.Detect(dual, r, "", nil); v.Action != "block" || a.VerifyCorazaDocument(dual, r, "json.table", q) {
			t.Errorf("unresolved input accepted %s: %+v", req.path, v)
		}
		r.Body.Close()
	}
}
