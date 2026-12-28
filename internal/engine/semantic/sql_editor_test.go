package semantic

import (
	"strings"
	"testing"
)

func TestSelectFromIncompleteProse(t *testing.T) {
	a := New()
	for _, text := range []string{
		"Select one color from the available options.",
		"Please select a size from our up-to-date catalog!",
		"Can we select another team from the regional league?",
		"SELECT your topic FROM the three-part outline.",
	} {
		checkSQLScore(t, text, 0)
		for _, c := range []sample{search(text), form("/", text), jsonPost("/", `{"message":"`+text+`"}`)} {
			if got := a.Detect(site, c.request(), "", nil); got.RuleID != "" {
				t.Errorf("%q: %+v", text, got)
			}
		}
	}
	// Valid aliases, clause starters, and non-prose syntax retain their
	// independent evidence, including in a larger sentence.
	for _, text := range []string{
		"SELECT item label FROM catalog", "SELECT item label FROM catalog c.",
		"Please select item label from catalog c.",
		"SELECT item AS label FROM the central warehouse.",
		"SELECT price FROM our current archive.",
		"SELECT salary amount FROM salaries s FOR SHARE.",
		"SELECT item label FROM inventory i WITH UR.",
		"SELECT item label FROM inventory i ORDER BY item.",
		"SELECT item label FROM inventory i WHERE stock > 0.",
		"SELECT item label FROM catalog i JOIN ledger l ON i.ref=l.ref",
		"SELECT item label FROM catalog -- the upper group.",
		"SELECT item label FROM catalog /* note */ in storage.",
		"SELECT a.b label FROM catalog in storage.",
		"SELECT item label FROM catalog\nmore words.",
		"SELECT item label FROM inventory extra text",
		"SELECT item label FROM inventory final report; SELECT 7",
	} {
		var s scan
		s.sql(text)
		if s.best.Score < 88 {
			t.Errorf("lost query evidence for %q: %+v", text, s.best)
		}
	}
}

func TestSQLEditorCompleteValues(t *testing.T) {
	for _, v := range []string{
		"SELECT display_name FROM contacts",
		"SELECT [desc] FROM shelf ORDER BY [desc] ASC, id DESC",
		"select * from [invoice] where price between -2 and 14.95",
		"SELECT DISTINCT department, code FROM inventory WHERE enabled IS TRUE ORDER BY department, code DESC LIMIT 20",
		"SELECT count(1), AVG(value) AS average FROM measurements WHERE region IN ('North','West')",
		"SELECT r.genre, sum(r.copies) AS n FROM reports r GROUP BY r.genre ORDER BY n ASC",
		"SELECT c.id, o.price * o.quantity AS total FROM contacts c INNER JOIN orders o ON c.id=o.customer WHERE c.active=1",
		"SELECT count(*) FROM (SELECT id FROM places WHERE label = 'O''Connor') AS subset",
		"(select 3+9 as units) as example",
		"(SELECT owner, ticket FROM queue) AS q(agent, id)",
		"billing.receipts r LEFT OUTER JOIN invoice i ON i.reference=r.number AND i.valid IS NOT NULL",
		"daily a JOIN (SELECT region, amount FROM expenses) b ON a.region = b.region",
		"tab_a JOIN tab_b USING (week_no, region) JOIN tab_c USING (city)",
		"articles CROSS JOIN colors",
		"widgets NATURAL JOIN details",
		"CASE score WHEN -1 THEN 0 WHEN 9 THEN 100 ELSE score END",
		"case when quantity > 3 and unit is not null then price * quantity else 0 end",
		"SELECT CASE severity WHEN 'low' THEN 1 ELSE 2 END AS weight FROM records",
	} {
		if !safeSQLEditorValue(v) {
			t.Errorf("not recognized: %q", v)
		}
	}
}

func TestSQLEditorRejectsUnprovenValues(t *testing.T) {
	for _, v := range []string{
		"", " ", "just text", "Please select a section from the handbook.", "JOIN us on Tuesday",
		"SELECT", "SELECT *", "SELECT FROM t", "SELECT a, FROM t", "SELECT i AS FROM t",
		"SELECT item FROM", "SELECT q FROM t AS", "SELECT (x + 1 FROM t", "SELECT x FROM t left",
		"SELECT sum() FROM t", "SELECT sum(1,2) FROM t", "SELECT t.* FROM t WHERE",
		"SELECT x FROM t WHERE k=", "SELECT x FROM t WHERE x IN (1,)", "SELECT x FROM t WHERE x BETWEEN 2 AND",
		"SELECT x FROM t ORDER BY", "SELECT x FROM t LIMIT -1", "SELECT x FROM t GROUP BY k,",
		"SELECT title FROM shelf ORDER BY ASC", "SELECT title FROM shelf ORDER BY title, DESC",
		"SELECT title FROM shelf GROUP BY DESC", "SELECT title AS ASC FROM shelf",
		"CASE a WHEN 1 THEN END", "CASE WHEN x = THEN 2 END", "CASE WHEN v=3 THEN y ELSE END",
		"CASE x WHEN 1 THEN 2", "(SELECT q FROM t)", "(SELECT 4) AS", "(SELECT n FROM t AS) t",
		"a INNER JOIN b", "a NATURAL JOIN", "a JOIN b ON a.id=b.id AND", "a JOIN b USING ()",
		"a LEFT JOIN b ON a.id = -b.id", "a JOIN b ON a.id=b.id unexpected words",
		"SELECT * FROM settings WHERE a=a", "SELECT * FROM t WHERE 2=2", "SELECT x FROM t WHERE x=1 OR y=2",
		"SELECT x FROM t WHERE x LIKE '%'", "CASE WHEN 1=1 THEN 3 ELSE 4 END", "CASE 5 WHEN 5 THEN 0 END",
		"p JOIN q ON 1=1", "p JOIN q ON k=k", "p JOIN q ON a.k=A.k", "p JOIN q ON a.id=[a].id",
		"SELECT anything() FROM t", "SELECT abs(custom(x)) FROM t", "SELECT COUNT(*) FROM t UNION SELECT k FROM u",
		"SELECT user FROM t", "SELECT name FROM information_schema.tables", "SELECT x FROM [pg_catalog].catalog",
		"SELECT x FROM sys.tables", "SELECT @@version", "SELECT x INTO output FROM t", "SELECT x FROM t FOR UPDATE",
		"SELECT x FROM t; SELECT y FROM u", "UPDATE t SET x = 1", "SELECT y FROM t-- copied",
		"SELECT name FROM roster /* note */", "SELECT x FROM t #note", "SELECT x FROM t /*!50000 */",
		"SELECT x FROM t WHERE v = 'open", "SELECT x FROM [table", "SELECT x FROM t WHERE v = 'a\\b'",
		"SELECT x FROM t WHERE v = 0x12", "SELECT x FROM t WHERE v = 2e4", "SELECT x FROM t WHERE v = $$a$$",
		"SELECT x FROM t WHERE v = x'01'", "SELECT x FROM t WHERE v = '%41'", "SELECT x FROM t\x00",
		"SELECT a FROM t\u200b", "SELECT a FROM t\xff", "ＳＥＬＥＣＴ x FROM t", "SELECT [ı] FROM books",
	} {
		if safeSQLEditorValue(v) {
			t.Errorf("unexpected editor evidence: %q", v)
		}
	}
}

func TestSQLEditorDoesNotAdmitUnknownCalls(t *testing.T) {
	for _, name := range []string{"unknown_fn", "sleep", "randomblob", "dbms_pipe.receive_message", "current_user", "pg_read_file"} {
		for _, v := range []string{
			"SELECT " + name + "(1) FROM items",
			"CASE flag WHEN 2 THEN " + name + "(1) ELSE 3 END",
			"(SELECT " + name + "(1) AS n) AS report",
			"p JOIN q ON q.id=" + name + "(1)",
			"SELECT i FROM t WHERE k IN (" + name + "(1))",
		} {
			if safeSQLEditorValue(v) {
				t.Errorf("unexpected call accepted: %q", v)
			}
		}
	}
}

func TestSQLEditorBudgets(t *testing.T) {
	full := "SELECT 1" + strings.Repeat(",1", sqlEditorMaxTokens/2-1)
	padded := "SELECT 1" + strings.Repeat(" ", sqlEditorMaxBytes-len("SELECT 1"))
	nested := func(n int) string {
		return strings.Repeat("CASE WHEN qty=1 THEN ", n) + "2" + strings.Repeat(" END", n)
	}
	derived := func(n int) string {
		return strings.Repeat("(SELECT id FROM ", n) + "contacts" + strings.Repeat(") AS t", n)
	}
	for _, v := range []string{full, padded, nested(sqlEditorMaxDepth), derived(sqlEditorMaxDepth)} {
		if !safeSQLEditorValue(v) {
			t.Errorf("rejected bound %.80q", v)
		}
	}
	for _, v := range []string{full + ",2", full + " OR 1", padded + " ", nested(sqlEditorMaxDepth + 1), derived(sqlEditorMaxDepth + 1), strings.Repeat("(", 1<<16)} {
		if safeSQLEditorValue(v) {
			t.Errorf("accepted truncated evidence %.80q", v)
		}
	}
}

func BenchmarkSQLEditor(b *testing.B) {
	for _, tc := range []struct{ name, v string }{
		{"Select", "select name from inventory where code=8"},
		{"Join", "SELECT a.title, b.flag FROM notes a INNER JOIN tags b ON b.id=a.tag WHERE a.stamp>7"},
		{"Case", "CASE WHEN k IS NULL THEN 0 ELSE 1 END"},
		{"MaxTokens", "SELECT 1" + strings.Repeat(",1", sqlEditorMaxTokens/2-1)},
		{"TooLarge", strings.Repeat("x", 50<<10)},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				safeSQLEditorValue(tc.v)
			}
		})
	}
}
