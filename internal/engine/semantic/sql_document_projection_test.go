package semantic

import (
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"testing"
)

func TestSQLProjectionReportEvidence(t *testing.T) {
	a := New()
	dual := site
	dual.Engines.Coraza = true
	for _, query := range []string{
		"SELECT district, day, COUNT(1) AS visits FROM attendance GROUP BY day, district ORDER BY visits DESC",
		"SELECT r.sector, SUM(r.fee), r.period FROM revenue AS r GROUP BY period, r.sector ORDER BY period",
		"SELECT LOWER(unit) AS label, COUNT(*) FROM readings GROUP BY unit",
		"SELECT a.title, b.fare AS cost FROM routes a LEFT JOIN prices b ON b.route_id = a.id ORDER BY cost DESC",
		"SELECT a.title, AVG(b.fare) AS mean FROM routes a JOIN prices b ON a.id=b.route_id GROUP BY a.title ORDER BY mean, a.title",
		"SELECT s.town, r.units * r.rate AS volume FROM stations s JOIN readings r ON s.id=r.station ORDER BY volume DESC",
		"SELECT code, ABS(change) AS distance FROM shifts WHERE day IN (1,4) ORDER BY code LIMIT 30",
		"SELECT DISTINCT code, UPPER(title) AS caption FROM pages WHERE archived IS NOT TRUE ORDER BY caption, code",
		"SELECT b.sku, b.rate * b.units AS amount FROM batches b WHERE b.rate BETWEEN 2 AND 5 ORDER BY amount DESC",
		"SELECT mark, weight + margin AS upper_bound FROM parcels ORDER BY upper_bound, mark LIMIT 15",
		"SELECT category AS label, weight - 0.5 AS adjusted FROM parcels ORDER BY adjusted DESC, label LIMIT 9",
		"SELECT unit, price * 1.25 AS scaled FROM offers ORDER BY scaled LIMIT 10",
	} {
		if !safeSQLEditorValue(query) || !safeSQLDocument(query) {
			t.Errorf("missing linked projection: %s", query)
		}
		for _, suffix := range []string{"; SELECT qty FROM records", " /* note */", "\x00", "\u200b", " UNION SELECT qty FROM records"} {
			if safeSQLDocument(query + suffix) {
				t.Errorf("accepted a complete prefix with trailing input: %q", query+suffix)
			}
		}
		var s scan
		s.sql(query)
		if s.best.RuleID != "sem-sqli-select" {
			t.Errorf("ordinary detection lost: %s: %+v", query, s.best)
		}
		r := form("/archive", query).request()
		if v := a.Detect(dual, r, "", nil); v.RuleID != "" || !a.VerifyCorazaDocument(dual, r, "content", query) {
			t.Errorf("unresolved form report: %s: %+v", query, v)
		}
		r.Body.Close()
	}
}

func TestSQLProjectionAliasBudget(t *testing.T) {
	const base = "SELECT line, rate * units AS amount FROM charges ORDER BY amount LIMIT 10"
	var buf [sqlEditorMaxTokens]token
	padding := sqlEditorMaxTokens - len(sqlEditorTokens(base, &buf))
	var fields strings.Builder
	// Each additional explicitly named column consumes four tokens.
	for i := range padding / 4 {
		n := strconv.Itoa(i)
		fields.WriteString("attr" + n + " AS col" + n + ", ")
	}
	tail := fields.String() + strings.TrimPrefix(base, "SELECT ")
	if !safeSQLDocument("SELECT "+tail) ||
		safeSQLDocument("SELECT item AS extra, "+tail) ||
		safeSQLDocument("SELECT "+strings.Replace(tail, "AS col0", "AS AMOUNT", 1)) {
		t.Fatal("lost token bound or uniqueness at the end of a long projection")
	}
}

func TestSQLProjectionRejectsAmbiguity(t *testing.T) {
	for _, query := range []string{
		"SELECT a, b AS label FROM t ORDER BY label LIMIT 3",
		"SELECT a, b AS label FROM t WHERE active IS TRUE ORDER BY label",
		"SELECT a, b * c AS score FROM t",
		"SELECT a, b * c AS score FROM t WHERE ready IS TRUE LIMIT 3",
		"SELECT a, b * c AS score FROM t ORDER BY score",
		"SELECT a, b * c AS score FROM t WHERE live IS TRUE ORDER BY score LIMIT 0",
		"SELECT a, b * c AS score FROM t ORDER BY a LIMIT 3",
		"SELECT a, b * c AS score FROM t ORDER BY score, extra LIMIT 3",
		"SELECT a, b * c AS score FROM t ORDER BY t.score LIMIT 3",
		"SELECT a, b * c AS b FROM t ORDER BY b LIMIT 3",
		"SELECT a, b * c AS score FROM t WHERE score > 2 ORDER BY score",
		"SELECT a, b * c AS score FROM t WHERE ready IS TRUE ORDER BY x.score LIMIT 3",
		"SELECT a, b * x.c AS score FROM t WHERE ready IS TRUE ORDER BY score LIMIT 3",
		"SELECT a, b * b AS score FROM t WHERE ready IS TRUE ORDER BY score LIMIT 3",
		"SELECT a, b * 0.00 AS score FROM t ORDER BY score LIMIT 4",
		"SELECT a, b + 0 AS score FROM t ORDER BY score LIMIT 4",
		"SELECT a, b * 01.00 AS score FROM t ORDER BY score LIMIT 4",
		"SELECT a, a + 1 AS score FROM t ORDER BY score LIMIT 4",
		"SELECT a, ABS(a) AS score FROM t ORDER BY score LIMIT 4",
		"SELECT a, LOWER(x.b) AS score FROM t WHERE a > 1 ORDER BY score LIMIT 4",
		"SELECT a, lower(b) FROM t WHERE a > 1 ORDER BY a LIMIT 4",
		"SELECT a, 3 * 2 AS score FROM t WHERE a > 1 ORDER BY score LIMIT 4",
		"SELECT a, b * c + d AS score FROM t WHERE a > 1 ORDER BY score LIMIT 4",
		"SELECT a, b + 'value' AS score FROM t WHERE a > 1 ORDER BY score LIMIT 4",
		"SELECT a, b + c AS A FROM t WHERE a > 1 ORDER BY a LIMIT 4",
		"SELECT a AS score, b + c AS SCORE FROM t WHERE a > 1 ORDER BY score LIMIT 4",
		"SELECT LOWER(a) AS score, score FROM t WHERE a > 1 ORDER BY score LIMIT 4",
		"SELECT a, b, COUNT(1) FROM t GROUP BY b, c",
		"SELECT a, b, COUNT(1) FROM t GROUP BY b, a, x.c",
		"SELECT a, b + c AS amount, COUNT(*) FROM t GROUP BY b, a",
		"SELECT a, COUNT(1) FROM t WHERE b > 1 ORDER BY a LIMIT 4",
		"SELECT a, COUNT(1) FROM t GROUP BY a ORDER BY x.a",
		"SELECT a, COUNT(1) FROM t GROUP BY a ORDER BY extra",
		"SELECT a, COUNT(1), b FROM t GROUP BY b, b",
		"SELECT p.a, q.b AS title FROM t p JOIN u q ON p.id=q.id WHERE title=1 ORDER BY title",
		"SELECT p.a, q.b AS title FROM t p JOIN u q ON p.id=q.id ORDER BY b",
		"SELECT p.a, q.b AS title FROM t p JOIN u q ON p.id=q.id ORDER BY x.title",
		"SELECT p.a, ABS(q.b) AS score FROM t p JOIN u q ON p.id=q.id ORDER BY p.a, b",
		"SELECT p.a, ABS(p.b) AS score FROM t p JOIN u q ON p.id=q.id ORDER BY score",
	} {
		if !safeSQLEditorValue(query) {
			t.Errorf("case did not exercise the narrower document check: %s", query)
		}
		if safeSQLDocument(query) {
			t.Errorf("accepted ambiguous report: %s", query)
		}
	}
}

func BenchmarkSQLDocumentProjection(b *testing.B) {
	for _, tc := range []struct{ name, text string }{
		{"calculation", "SELECT line, rate * units AS amount FROM charges ORDER BY amount LIMIT 10"},
		{"group", "SELECT district, day, COUNT(1) AS visits FROM attendance GROUP BY day, district ORDER BY visits"},
		{"join", "SELECT a.title, AVG(b.fare) AS mean FROM routes a JOIN prices b ON a.id=b.route_id GROUP BY a.title ORDER BY mean"},
		{"unbound", "SELECT line, rate * units AS amount FROM charges ORDER BY t.amount LIMIT 10"},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				safeSQLDocument(tc.text)
			}
		})
	}
}

func TestSQLProjectionRemainsScoped(t *testing.T) {
	const query = "SELECT p.line, p.rate * p.units AS amount FROM parts p WHERE p.opened IS TRUE ORDER BY amount DESC"
	a := New()
	dual := site
	dual.Engines.Coraza = true
	body, err := json.Marshal(map[string]string{"description": query})
	if err != nil {
		t.Fatal(err)
	}
	saved := jsonPost("/drafts", string(body))
	r := saved.request()
	if v := a.Detect(dual, r, "", nil); v.RuleID != "" ||
		!a.VerifyCorazaDocument(dual, r, "json.description", query) ||
		a.VerifyCorazaDocument(dual, r, "json.sibling", query) {
		t.Errorf("independent review: %+v", v)
	}
	data, err := io.ReadAll(r.Body)
	r.Body.Close()
	if err != nil || string(data) != saved.body {
		t.Fatal("document body changed")
	}
	observe := dual
	observe.Mode = "observe"
	if v := a.Detect(observe, saved.request(), "", nil); v.RuleID != "sem-sqli-select" {
		t.Errorf("lost observation: %+v", v)
	}
	for _, tc := range []sample{
		search(query),
		form("/drafts", strings.Replace(query, "p.rate", "z.rate", 1)),
		form("/drafts", query+"; SELECT line FROM parts"),
		form("/drafts", query+" /* note */"),
		form("/drafts", query+" UNION SELECT line, units FROM parts"),
		form("/drafts", strings.Replace(query, "p.rate * p.units", "other_fn(p.rate)", 1)),
		jsonPost("/drafts", `{"description":"`+query+`","related":"SELECT line FROM parts"}`),
	} {
		if v := a.Detect(dual, tc.request(), "", nil); v.Action != "block" {
			t.Errorf("unexplained SQL: %s %s: %+v", tc.path, tc.body, v)
		}
	}
}
