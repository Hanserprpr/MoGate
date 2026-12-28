package semantic

import "testing"

func TestWindowColumnsPreserveSelectContext(t *testing.T) {
	const q = "SELECT SUM(t.fee) OVER (PARTITION BY t.region, t.day ORDER BY t.origin DESC, t.stop ASC) AS subtotal, t.seq FROM trips t"
	var scratch [sqlMaxTokens]token
	p := sqlParser{tokens: tokenizeSQL(q, scratch[:]).tokens}
	stmt, ok := p.parseStatement().(*sqlSelectStmt)
	if !ok || p.incomplete || len(p.tokens) != 0 || stmt.from == nil || stmt.implicitAlias || len(stmt.columns) != 2 {
		t.Fatalf("lost window source or projection: %v", p.tokens)
	}
	clause, ok := stmt.columns[0].(*sqlClause)
	if !ok || clause.kind != "OVER" || len(clause.items) != 4 {
		t.Fatalf("unexpected window: %v", stmt.columns[0])
	}
	if call, ok := clause.previous.(*sqlCallExpr); !ok || call.name != "SUM" || len(call.args) != 1 {
		t.Fatal("lost window argument")
	}
	for i, name := range []string{"T.REGION", "T.DAY", "T.ORIGIN", "T.STOP"} {
		if id, ok := clause.items[i].(*sqlIdent); !ok || id.name != name {
			t.Fatalf("unexpected window key at %d", i)
		}
	}
	// Evidence on a key and on the original call must both survive
	// identification of the outer SELECT.
	for _, tc := range []struct{ expr, rule string }{
		{"SUM(fee) OVER ()", "sem-sqli-select"},
		{"COUNT(*) OVER (PARTITION BY section)", "sem-sqli-select"},
		{"ROW_NUMBER() OVER (ORDER BY seq)", "sem-sqli-select"},
		{"RANK() OVER (ORDER BY CURRENT_USER)", "sem-sqli-metadata"},
		{"COALESCE(fee, 0) OVER (ORDER BY seq)", "sem-sqli-function"},
	} {
		var scan scan
		scan.sql("SELECT " + tc.expr + " AS n FROM scores")
		if scan.best.RuleID != tc.rule {
			t.Errorf("%q: got %s, want %s", tc.expr, scan.best.RuleID, tc.rule)
		}
	}
}

func TestWindowRecoveryKeepsOriginalCursor(t *testing.T) {
	for _, suffix := range []string{"OVER", "OVER (", "OVER (ORDER)", "OVER (PARTITION k)", "OVER (ORDER BY x+1)", "OVER (PARTITION BY a,)", "OVER (ORDER BY q.)", "OVER (ORDER BY day"} {
		var scratch [sqlMaxTokens]token
		tokens := tokenizeSQL(suffix, scratch[:]).tokens
		p := sqlParser{tokens: tokens}
		call := &sqlCallExpr{name: "RANK"}
		if p.windowClause(call) != call || p.incomplete || len(p.tokens) != len(tokens) {
			t.Errorf("incorrectly consumed %q", suffix)
		}
	}
}
