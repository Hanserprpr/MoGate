package semantic

import (
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestSQLDocumentParameterReports(t *testing.T) {
	for _, query := range []string{
		"SELECT depot, line FROM schedules WHERE day=? AND shift <> ? ORDER BY line LIMIT 7",
		"select depot, line from schedules where day=:day_1 and shift != :ShiftNo order by line limit 5",
		"SELECT depot, COUNT(*) FROM schedules WHERE day >= :start_day AND day < :end_day GROUP BY depot",
		"SELECT p.title, r.seats FROM plays p JOIN rooms r ON p.room=r.id WHERE r.seats>?",
		"SELECT p.title, r.seats FROM plays p LEFT JOIN rooms r ON r.id=p.room WHERE p.week=:week AND r.week=:week",
		"SELECT item, cost * units AS total FROM entries WHERE units <= ? AND active IS TRUE ORDER BY total",
		"SELECT item, cost FROM entries WHERE label = 'A:12' AND units = ?\nORDER BY item LIMIT 3",
	} {
		if !safeSQLDocument(query) || !safeSQLEditorValue(query) {
			t.Errorf("unrecognized report: %q", query)
		}
		var s scan
		s.sql(query)
		if s.best.RuleID != "sem-sqli-select" {
			t.Errorf("ordinary detector lost SQL evidence: %q: %+v", query, s.best)
		}
		for _, suffix := range []string{" ;", " /* note */", " AND", "\x00", "\u200b", " SELECT qty FROM items"} {
			if safeSQLDocument(query+suffix) || safeSQLEditorValue(query+suffix) {
				t.Errorf("accepted a prefix: %q", query+suffix)
			}
		}
	}
	// A literal containing a colon stays in the ordinary editor grammar.
	const literal = "SELECT label FROM schedules WHERE shift='09:35'"
	if !safeSQLEditorValue(literal) || safeSQLDocument(literal) {
		t.Fatal("colon in a quoted value changed editor scope")
	}
}

func TestSQLDocumentParameterRestrictions(t *testing.T) {
	reject := func(query string) {
		t.Helper()
		if safeSQLDocument(query) || safeSQLEditorValue(query) {
			t.Errorf("unexpected parameter evidence: %q", query)
		}
	}
	for _, rhs := range []string{
		":", ": value", ":2", ":_id", "::value", ":a.b", ":a$b", ":a:other", ":name()", ":量",
		"??", "?2", "?AND b = ?", "? + 1", "-?", "(:value)", "? AND b=:b", ":a AND b=?",
		":select", ":true", ":asc", ":left", ":using", ":current_user", ":pg_catalog", ":sqlite_schema", ":sleep", ":user",
		":password", ":api_key", ":accessToken", ":SessionId", ":secret", ":key", ":" + strings.Repeat("a", 65),
		"? OR b = ?", "? AND b =", "? AND b = :",
	} {
		reject("SELECT a, b FROM items WHERE a=" + rhs + " ORDER BY b LIMIT 5")
	}
	for _, clause := range []string{
		"? = 3", ":arg = b", "a IS ?", "a LIKE :pattern", "a IN ( ? )",
		"a BETWEEN ? AND 8", "a BETWEEN 1 AND :hi", "a = ? AND b IN (1, ? )",
		"a = ? AND b = b", "other.a = ?", "1 = :arg", "secret = ?",
	} {
		reject("SELECT a, b FROM items WHERE " + clause + " ORDER BY b LIMIT 5")
	}
	for _, query := range []string{
		"SELECT ? FROM items", "SELECT a, :b FROM items WHERE a=1 ORDER BY a LIMIT 3",
		"SELECT a, b FROM :source WHERE a=1 ORDER BY a LIMIT 3",
		"SELECT a, b FROM items WHERE a=1 ORDER BY :field LIMIT 3",
		"SELECT a, b FROM items WHERE a=1 ORDER BY a LIMIT ?",
		"SELECT a, COUNT(*) FROM items WHERE b=1 GROUP BY ?",
		"SELECT a, b FROM items WHERE a=?",
		"SELECT a, b FROM items WHERE a=? ORDER BY b",
		"SELECT a, b FROM items WHERE a=? ORDER BY b LIMIT 0",
		"SELECT a FROM items WHERE a=:arg ORDER BY a LIMIT 8",
		"SELECT a, COUNT(*) FROM items WHERE b=:arg GROUP BY b",
		"SELECT a, b+c AS total FROM items WHERE total=? ORDER BY total",
		"SELECT a, b FROM (SELECT a, b FROM things WHERE a=?) AS items ORDER BY a LIMIT 3",
		"SELECT x.a, y.b FROM x JOIN y ON x.id=:id",
		"SELECT x.a, y.b FROM x JOIN y ON x.id=y.id AND y.b=?",
		"SELECT x.a, y.b FROM x JOIN y ON x.id=y.id WHERE a=?",
		"SELECT x.a, y.b FROM x JOIN y ON x.id=y.id WHERE z.a=:arg",
		"x JOIN y ON x.id=?", "CASE WHEN a = ? THEN 1 ELSE 0 END",
	} {
		reject(query)
	}
}

func TestSQLDocumentParameterBounds(t *testing.T) {
	name := ":Ab" + strings.Repeat("x", 62)
	query := "SELECT a, b FROM items WHERE a=" + name + " ORDER BY b LIMIT 5"
	var buf [sqlEditorMaxTokens]token
	tokens := sqlEditorTokens(query, &buf)
	if len(tokens) < 10 || tokens[9].text != name || !sqlDocumentParameter(tokens[9]) {
		t.Fatal("parameter spelling or token boundary lost")
	}
	fullBytes := query + strings.Repeat(" ", sqlEditorMaxBytes-len(query))
	gap := sqlEditorMaxTokens - len(tokens)
	fullTokens := "SELECT " + strings.Repeat("c,", gap/2) + strings.TrimPrefix(query, "SELECT ")
	if gap%2 != 0 {
		fullTokens = "SELECT DISTINCT " + strings.TrimPrefix(fullTokens, "SELECT ")
	}
	for _, check := range []func(string) bool{safeSQLDocument, safeSQLEditorValue} {
		if !check(fullBytes) || check(fullBytes+" ") || !check(fullTokens) ||
			check(strings.Replace(fullTokens, "FROM items", "FROM items t", 1)) {
			t.Fatal("parameterized query changed byte or token budget")
		}
	}
}

func TestSQLDocumentParameterRequestScope(t *testing.T) {
	const query = "SELECT depot, COUNT(*) FROM schedules WHERE day >= :first_day GROUP BY depot"
	const positional = "SELECT line, depot FROM schedules WHERE day=? ORDER BY line LIMIT 6"
	a := New()
	dual := site
	dual.Engines.Coraza = true
	body, err := json.Marshal(map[string]string{"draft": query})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		req        sample
		key, value string
	}{
		{jsonPost("/draft", string(body)), "json.draft", query},
		{form("/draft", positional), "content", positional},
	} {
		r := tc.req.request()
		for range 2 {
			if v := a.Detect(dual, r, "", nil); v.RuleID != "" ||
				!a.VerifyCorazaDocument(dual, r, tc.key, tc.value) ||
				a.VerifyCorazaDocument(dual, r, "other", tc.value) {
				t.Errorf("document attribution failed: %q: %+v", tc.value, v)
			}
		}
		raw, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil || string(raw) != tc.req.body {
			t.Fatal("changed request body", err)
		}
	}
	bound := editorTestSite("sql", "form", "content")
	if v := a.Detect(bound, form("/draft", query).request(), "", nil); v.RuleID != "" {
		t.Errorf("explicit editor: %+v", v)
	}
	observe := dual
	observe.Mode = "observe"
	if v := a.Detect(observe, form("/draft", query).request(), "", nil); v.RuleID != "sem-sqli-select" {
		t.Errorf("missing observation: %+v", v)
	}
	for _, req := range []sample{
		search(query), form("/draft", query+" /* note */"),
		form("/draft", "SELECT depot FROM schedules WHERE day=:first_day"),
		jsonPost("/draft", `{"draft":"`+positional+`","other":"SELECT depot FROM schedules"}`),
	} {
		if v := a.Detect(dual, req.request(), "", nil); v.Action != "block" {
			t.Errorf("unexplained query: %s %s: %+v", req.path, req.body, v)
		}
	}
	private := form("/draft", strings.Replace(query, ":first_day", ":secret", 1))
	if v := a.Detect(bound, private.request(), "", nil); v.Action != "block" || v.MatchedPayload != "[redacted]" {
		t.Errorf("sensitive name was not protected: %+v", v)
	}
}
