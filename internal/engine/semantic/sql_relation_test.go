package semantic

import (
	"fmt"
	"strings"
	"testing"
)

func TestRelationalEvidence(t *testing.T) {
	a := New()
	for _, table := range []string{"sd.books", "inventory_7", "[invoices]"} {
		for _, clause := range []string{
			"%s b LEFT OUTER JOIN archive a ON b.ref = a.ref AND b.revision > a.revision",
			"%s FULL JOIN ledger USING (serial, stamp)",
			"%s INNER JOIN labels ON labels.active IS NOT NULL",
			"%s NATURAL JOIN last_year",
			"%s AS b CROSS JOIN copies AS c",
			"%s b JOIN (SELECT 2 AS n) q ON q.n = b.quantity",
		} {
			v := fmt.Sprintf(clause, table)
			for _, req := range []sample{search(v), form("/", v), jsonPost("/", fmt.Sprintf(`{"record":[{"item":%q}]}`, v))} {
				got := a.Detect(site, req.request(), "", nil)
				if got.RuleID != "sem-sqli-relation" {
					t.Errorf("%q: %+v", v, got)
				}
			}
		}
	}
	for _, v := range []string{"(SELECT 12*3) AS total", "(SELECT 99 AS n) AS items(id)", "CASE grade WHEN 2 THEN 18 WHEN 3 THEN 21 ELSE 5 END", "CASE WHEN x <> 2 AND y IS NULL THEN 9 END"} {
		checkSQLScore(t, v, 90)
	}
	for _, v := range []string{"please join in", "join a club on Friday", "speakers join us on stage", "staff left early", "chapter AS intro", "(select 3) notes", "(SELECT 3) AS", "fruit CROSS JOIN", "left join messages on", "ledger join team using (", "catalog join tags on labels=", "math join unit on a=b and", "book AS b JOIN catalogue ON b.id=other.", "case study when ready", "CASE grade WHEN 2 THEN END", "1 + 3 / 6"} {
		checkSQLScore(t, v, 0)
	}
}

func TestSimpleCaseEvaluation(t *testing.T) {
	var buf [sqlMaxTokens]token
	for _, test := range []struct {
		input  string
		result sqlValue
	}{
		{"case 6 when 3 then 7 when 6 then 9 else 8 end", sqlNumber(9)},
		{"case 'red' when 'blue' then 8 else 7 end", sqlNumber(7)},
		{"case col when 5 then 1 else 0 end", sqlValue{}},
	} {
		p := sqlParser{tokens: tokenizeSQL(test.input, buf[:]).tokens}
		got := (sqlAnalysis{scan: &scan{}}).eval(p.parseStatement(), "")
		if got != test.result || len(p.tokens) != 0 {
			t.Errorf("%q => %+v remainder %d", test.input, got, len(p.tokens))
		}
	}
	for _, expr := range []string{strings.Repeat("CASE ", 800), strings.Repeat("JOIN t ON k=v ", 200), strings.Repeat("a.", 300) + "b"} {
		checkSQLScore(t, expr, 0)
	}
}

func TestWholeSQLRequiresCompleteOperands(t *testing.T) {
	for _, v := range []string{
		"staff join us on time is short", "the natural history club", "notes on a join with peers",
		"parts JOIN refs ON id = -", "tags JOIN refs ON id IN (4,)",
		"parts JOIN refs ON id = 'lost", "parts JOIN refs ON id = $q$lost",
		"parts CROSS JOIN [open", "parts JOIN refs ON id = 'unfinished''",
		"tags JOIN refs ON id = code NOT", "tags JOIN refs ON f(id,)=code",
		"(SELECT 5,) AS total", "(SELECT 5 FROM) AS total", "(SELECT 5 WHERE) AS total",
		"CASE level WHEN 5 THEN - END", "CASE WHEN a = b THEN 1 ELSE f(4,) END",
	} {
		checkSQLScore(t, v, 0)
	}
	for _, v := range []string{
		"abc a JOIN def d ON a.code=d.code LEFT JOIN ghi g USING (ref)",
		"parts JOIN refs ON label='it''s ready'",
		"catalog c JOIN variants v ON v.active IS TRUE AND c.n BETWEEN -3 AND 10",
		"CASE price WHEN -1 THEN 3 ELSE 9 END",
	} {
		checkSQLScore(t, v, 90)
	}
}
