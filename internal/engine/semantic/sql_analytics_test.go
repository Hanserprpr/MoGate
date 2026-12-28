package semantic

import (
	"encoding/json"
	"encoding/xml"
	"io"
	"strconv"
	"strings"
	"testing"
)

const (
	rankReport  = "SELECT zone, points, RANK() OVER (PARTITION BY zone ORDER BY points DESC) AS pos FROM trials ORDER BY zone, pos LIMIT 20"
	dailyReport = "SELECT DATE_TRUNC('day', stamp) AS bucket, COUNT(*) AS n FROM readings GROUP BY DATE_TRUNC('day', stamp) ORDER BY bucket"
)

func TestSQLAnalyticsRawSignal(t *testing.T) {
	a := New()
	dual := site
	dual.Engines.Coraza = true
	observe := dual
	observe.Mode = "observe"
	for _, q := range []string{
		rankReport, dailyReport,
		"SELECT s.team, s.hours, ROW_NUMBER() OVER (PARTITION BY s.team ORDER BY s.hours) AS seq FROM shifts s WHERE s.week = 5 ORDER BY seq",
		"SELECT DENSE_RANK() OVER (PARTITION BY team ORDER BY v.score ASC) AS place, team, score, member FROM votes v WHERE season = :season ORDER BY v.team DESC, place ASC LIMIT 10",
		"SELECT DATE(a.recorded) AS period, a.station, SUM(a.qty) AS volume FROM logs a GROUP BY DATE(recorded), station ORDER BY period, volume DESC",
		"SELECT DATE_TRUNC('month', stamp) AS period, AVG(temp) AS mean FROM entries WHERE stamp >= ? GROUP BY DATE_TRUNC('MONTH', stamp) HAVING AVG(temp) > 5 ORDER BY DATE_TRUNC('month', stamp)",
		"SELECT b.code, DATE(a.arrival) AS period, COUNT(*) AS visits FROM logs a JOIN branches b ON a.branch=b.id GROUP BY b.code, DATE(a.arrival) ORDER BY visits",
	} {
		var s scan
		s.sql(q)
		if s.best.RuleID != "sem-sqli-select" {
			t.Errorf("missing selection evidence %q: %+v", q, s.best)
		}
		if !safeSQLDocument(q) || !safeSQLEditorValue(q) {
			t.Errorf("unrecognized analysis: %q", q)
		}
		raw, err := json.Marshal(map[string]string{"analysis": q, "title": "Table"})
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			req sample
			key string
		}{
			{form("/charts", q), "content"},
			{jsonPost("/summary", string(raw)), "json.analysis"},
		} {
			r := tc.req.request()
			if v := a.Detect(dual, r, "", nil); v.Action != "" ||
				!a.VerifyCorazaDocument(dual, r, tc.key, q) || a.VerifyCorazaDocument(dual, r, "json.title", q) {
				t.Errorf("unresolved %s analysis %q: %+v", tc.key, q, v)
			}
			got, err := io.ReadAll(r.Body)
			r.Body.Close()
			if err != nil || string(got) != tc.req.body {
				t.Fatal("analysis body changed during review")
			}
		}
		if v := a.Detect(observe, form("/charts", q).request(), "", nil); v.RuleID != "sem-sqli-select" {
			t.Errorf("observation lost %q: %+v", q, v)
		}
		if v := a.Detect(dual, search(q).request(), "", nil); v.Action != "block" {
			t.Errorf("unscoped report accepted %q: %+v", q, v)
		}
	}
}

func TestSQLAnalyticsSiblings(t *testing.T) {
	a := New()
	dual := site
	dual.Engines.Coraza = true
	for _, q := range []string{rankReport, dailyReport} {
		for _, other := range []string{q, "SELECT item FROM collection", "{{ 13 + 4 }}"} {
			raw, err := json.Marshal(map[string]string{"table": q, "other": other})
			if err != nil {
				t.Fatal(err)
			}
			r := jsonPost("/charts", string(raw)).request()
			if v := a.Detect(dual, r, "", nil); v.Action != "block" || a.VerifyCorazaDocument(dual, r, "json.table", q) {
				t.Errorf("unresolved sibling cleared %q: %+v", other, v)
			}
			r.Body.Close()
		}
	}
}

func TestSQLAnalyticsScopedReview(t *testing.T) {
	a := New()
	dual := site
	dual.Engines.Coraza = true
	for _, q := range []string{rankReport, dailyReport} {
		var text strings.Builder
		if err := xml.EscapeText(&text, []byte(q)); err != nil {
			t.Fatal(err)
		}
		r := post("/notes", "application/xml", "<note><body>"+text.String()+"</body></note>").request()
		if v := a.Detect(dual, r, "", nil); v.Action != "" ||
			!a.VerifyCorazaXMLDocument(dual, r, "/note/body", q) || a.VerifyCorazaXMLDocument(dual, r, "/body", q) {
			t.Errorf("XML report attribution %q: %+v", q, v)
		}
		r.Body.Close()
	}
	for _, q := range []string{
		strings.Replace(rankReport, "zone, pos LIMIT", "zone LIMIT", 1),
		strings.Replace(rankReport, "points DESC", "t.points DESC", 1),
		strings.Replace(rankReport, "points DESC", "zone DESC", 1),
		strings.Replace(dailyReport, "'day'", "'hour'", 1),
		strings.Replace(dailyReport, "ORDER BY bucket", "ORDER BY stamp", 1),
		strings.Replace(dailyReport, "ORDER BY bucket", "HAVING bucket > 3", 1),
	} {
		r := form("/charts", q).request()
		if v := a.Detect(dual, r, "", nil); v.Action != "block" || a.VerifyCorazaDocument(dual, r, "content", q) {
			t.Errorf("unlinked analysis cleared %q: %+v", q, v)
		}
		r.Body.Close()
	}
}

func TestSQLAnalyticsRankingNeedsBindings(t *testing.T) {
	for _, edit := range [][2]string{
		{"zone, points,", "zone,"},
		{"zone, points,", "points,"},
		{"zone, points,", "zone, points AS value,"},
		{"zone, points,", "zone, points, points,"},
		{"zone, points,", "zone, points, ABS(extra) AS v,"},
		{"SELECT", "SELECT DISTINCT"},
		{"RANK()", "RANK(points)"},
		{"RANK()", "other_fn()"},
		{"PARTITION BY zone ", ""},
		{"ORDER BY points DESC", ""},
		{"PARTITION BY zone", "PARTITION BY t.zone"},
		{"PARTITION BY zone", "PARTITION BY zone, points"},
		{"points DESC", "zone DESC"},
		{"points DESC", "points ASC DESC"},
		{"points DESC", "points, zone"},
		{"points DESC", "3"},
		{"points DESC", "ABS(points)"},
		{"points DESC", "points + 1"},
		{"points DESC", "points DESC ROWS 1 PRECEDING"},
		{"points DESC)", "points DESC"},
		{"AS pos", ""},
		{"AS pos", "AS points"},
		{"AS pos", "AS pos, ROW_NUMBER() OVER (PARTITION BY zone ORDER BY points) AS seq"},
		{"FROM trials", "FROM trials WHERE pos > 4"},
		{"FROM trials", "FROM trials WHERE zone > points"},
		{"FROM trials", "FROM trials GROUP BY zone, points"},
		{"FROM trials", "FROM trials HAVING pos > 3"},
		{"FROM trials", "FROM trials JOIN teams ON teams.id=trials.team"},
		{"FROM trials", "FROM (SELECT zone, points FROM trials) AS t"},
		{"ORDER BY zone, pos", ""},
		{"zone, pos LIMIT", "zone LIMIT"},
		{"zone, pos LIMIT", "x.zone, pos LIMIT"},
		{"zone, pos LIMIT", "points, pos LIMIT"},
		{"zone, pos LIMIT", "pos, pos LIMIT"},
		{"zone, pos LIMIT", "zone, trials.pos LIMIT"},
		{"zone, pos LIMIT", "zone, pos, extra LIMIT"},
		{"LIMIT 20", ""},
		{"LIMIT 20", "LIMIT 0"},
		{"LIMIT 20", "LIMIT 20 trailing"},
	} {
		q := strings.Replace(rankReport, edit[0], edit[1], 1)
		if q == rankReport || safeSQLDocument(q) || safeSQLEditorValue(q) || reportKind(q) != noEditor {
			t.Errorf("unbound rank: %s", q)
		}
	}
}

func TestSQLAnalyticsCalendarNeedsBindings(t *testing.T) {
	for _, unit := range []string{"hour", "day", "week", "month", "quarter", "year"} {
		if !safeSQLDocument(strings.ReplaceAll(dailyReport, "'day'", "'"+unit+"'")) {
			t.Errorf("unrecognized date unit %s", unit)
		}
	}
	for _, expr := range []string{
		"DATE_TRUNC('other', stamp)", "DATE_TRUNC(' day', stamp)", "DATE_TRUNC(day, stamp)",
		"DATE_TRUNC(?, stamp)", "DATE_TRUNC('day', stamp, zone)", "DATE_TRUNC('day', missing.stamp)",
		"DATE_TRUNC('day', DATE(stamp))", "DATE('stamp')", "DATE(stamp + 1)", "other_fn(stamp)",
		"DATE(SELECT stamp FROM readings)", "DATE()", "DATE(1)", "DATE(stamp",
	} {
		q := strings.ReplaceAll(dailyReport, "DATE_TRUNC('day', stamp)", expr)
		if safeSQLDocument(q) || safeSQLEditorValue(q) || reportKind(q) != noEditor {
			t.Errorf("unsupported date expression: %s", q)
		}
	}
	for _, edit := range [][2]string{
		{"SELECT", "SELECT DISTINCT"},
		{"'day'", "'month'"},
		{"stamp", "other_col"},
		{"AS bucket", ""},
		{"AS bucket", "AS stamp"},
		{"AS bucket", "AS readings"},
		{"AS bucket", "AS n"},
		{"AS bucket", "AS bucket, DATE_TRUNC('day', stamp) AS extra"},
		{", COUNT(*) AS n", ""},
		{"COUNT(*)", "SUM(CASE WHEN color=2 THEN 1 ELSE 0 END)"},
		{"FROM readings", "FROM readings WHERE bucket IS NULL"},
		{"GROUP BY DATE_TRUNC('day', stamp)", ""},
		{"GROUP BY DATE_TRUNC('day', stamp)", "GROUP BY stamp"},
		{"GROUP BY DATE_TRUNC('day', stamp)", "GROUP BY bucket"},
		{"GROUP BY DATE_TRUNC('day', stamp)", "GROUP BY DATE(stamp)"},
		{"ORDER BY bucket", ", DATE_TRUNC('day', stamp)"},
		{"ORDER BY bucket", ", hidden"},
		{"ORDER BY bucket", ", stamp"},
		{"ORDER BY bucket", "HAVING bucket > 3"},
		{"ORDER BY bucket", "HAVING AVG(qty) > 4"},
		{"ORDER BY bucket", "ORDER BY DATE_TRUNC('hour', stamp)"},
		{"ORDER BY bucket", "ORDER BY stamp"},
		{"ORDER BY bucket", "ORDER BY readings.bucket"},
		{"ORDER BY bucket", "ORDER BY extra"},
		{"ORDER BY bucket", "ORDER BY bucket LIMIT 1 trailing"},
	} {
		q := strings.Replace(dailyReport, edit[0], edit[1], 1)
		if q == dailyReport || safeSQLDocument(q) || safeSQLEditorValue(q) || VerifyAggregateReport(q) || reportKind(q) != noEditor {
			t.Errorf("unbound calendar: %s", q)
		}
	}
}

func TestSQLAnalyticsCalendarScope(t *testing.T) {
	const inner = "SELECT DATE(stamp) AS period, COUNT(*) AS n FROM entries GROUP BY DATE(stamp)"
	const detail = "SELECT DATE(stamp) AS period, unit, COUNT(DISTINCT unit) AS n, SUM(hours) AS total FROM entries GROUP BY unit, DATE(stamp)"
	// A day may contain many timestamps. A raw unit grouped alongside
	// the day still permits at most one distinct unit per group.
	for _, q := range []string{
		inner + " HAVING COUNT(*) >= 2 ORDER BY n DESC",
		strings.Replace(detail, "DISTINCT unit", "DISTINCT stamp", 1) + " HAVING n > 1 AND SUM(hours) > 4 ORDER BY period, unit",
		detail + " HAVING n = 1 ORDER BY total DESC",
	} {
		if !VerifyAggregateReport(q) || reportKind(q) != reportDocument {
			t.Errorf("lost grouped evidence %q", q)
		}
	}
	for _, q := range []string{
		"SELECT DATE(stamp) AS period, units FROM entries WHERE units > 5 ORDER BY period LIMIT 8",
		"SELECT period, n FROM (" + inner + ") AS t ORDER BY n LIMIT 8",
		"WITH t AS (" + inner + ") SELECT period, n FROM t ORDER BY n LIMIT 8",
		"SELECT period, n FROM (" + inner + " HAVING n >= 2) AS t ORDER BY n LIMIT 8",
		inner + " HAVING n > 0",
		inner + " HAVING COUNT(*) > 2 AND n < 8",
		detail + " HAVING n > 1",
		detail + " HAVING COUNT(DISTINCT stamp) > 1",
		detail + " HAVING total > 2 AND SUM(hours) < 5",
		strings.Replace(detail, "unit, COUNT", "LOWER(unit) AS label, COUNT", 1),
	} {
		if reportKind(q) != noEditor || VerifyAggregateReport(q) || safeSQLEditorValue(q) || summaryPage(q) {
			t.Errorf("calendar escaped a single grouped scope: %q", q)
		}
	}
}

func TestSQLAnalyticsBounds(t *testing.T) {
	for _, q := range []string{rankReport, dailyReport} {
		padded := q + strings.Repeat(" ", sqlEditorMaxBytes-len(q))
		if !safeSQLDocument(padded) || safeSQLDocument(padded+" ") || safeSQLEditorValue(padded+" ") {
			t.Fatalf("byte limit for %q", q)
		}
	}
	var buf [sqlEditorMaxTokens]token
	padding := sqlEditorMaxTokens - len(sqlEditorTokens(rankReport, &buf))
	var fields strings.Builder
	for i := range padding / 2 {
		fields.WriteString("key" + strconv.Itoa(i) + ",")
	}
	q := "SELECT " + fields.String() + strings.TrimPrefix(rankReport, "SELECT ")
	if padding%2 != 0 {
		q = strings.Replace(q, "FROM trials", "FROM trials t", 1)
	}
	if len(sqlEditorTokens(q, &buf)) != sqlEditorMaxTokens || !safeSQLDocument(q) ||
		safeSQLDocument(strings.Replace(q, "pos LIMIT", "pos DESC LIMIT", 1)) {
		t.Fatal("ranking report lost its token bound")
	}
}

func BenchmarkSQLAnalytics(b *testing.B) {
	for _, tc := range []struct{ name, input string }{
		{"ranking", rankReport},
		{"calendar", dailyReport},
		{"hiddenKey", strings.Replace(rankReport, "zone, points,", "zone,", 1)},
		{"differentUnit", strings.Replace(dailyReport, "'day'", "'month'", 1)},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				safeSQLDocument(tc.input)
			}
		})
	}
}
