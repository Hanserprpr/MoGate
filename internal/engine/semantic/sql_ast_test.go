package semantic

import (
	"strings"
	"testing"
	"time"
)

func TestSQLASTFindings(t *testing.T) {
	for _, tc := range []struct {
		input, rule string
		score       int
	}{
		{"1' AND (SELECT CASE WHEN (1=1) THEN SLEEP(5) ELSE 0 END)--", "blind", 90},
		{"1' OR 2+2=4#", "tautology", 90},
		{"1' OR 0x61=0x61--", "tautology", 90},
		{"admin' AND '1'='1", "tautology", 90},
		{"(select(0)from(select(sleep(15)))v)", "blind", 90},
		{"1 UNION ALL SELECT NULL,table_name FROM information_schema.tables", "union", 95},
		{"1; DROP TABLE users;--", "stacked", 95},
		{"1' OR EXISTS(SELECT 1 FROM users)--", "subquery", 90},
		{"select count(*) from [users] where id=42", "select", 88},
		{"1) OR 12=12", "tautology", 90},
		{"1 OR NOT FALSE", "tautology", 90},
		{"1 OR 1=0", "tautology", 90},
		{"1 OR 1+2*3=7", "tautology", 90},
		{"1 OR 2 NOT BETWEEN 3 AND 5", "tautology", 90},
		{"1 OR 3 IN (1,2,3)", "tautology", 90},
		{"1 OR NULL IS NULL", "tautology", 90},
		{"1 OR CASE WHEN 1=1 THEN 1 ELSE 0 END", "case", 90},
		{"1=1/*", "tautology", 90},
		{"'a'='a'--", "tautology", 90},
		{"-1134') OR JSON_EXTRACT('{}', '$.id')=3", "function", 90},
		{"LOAD_FILE('file')", "blind", 90},
		{"UN/**/ION", "obfuscated", 95}, {"SEL/**/ECT", "obfuscated", 95}, {"/*!SELECT*/", "obfuscated", 95},
		{"UNION/**/SELECT 1", "union", 95},
		{"1; PRAGMA database_list", "stacked", 95},
	} {
		var s scan
		s.sql(tc.input)
		if s.best.RuleID != "sem-sqli-"+tc.rule || s.best.Score != tc.score || !strings.HasPrefix(s.best.RuleMsg, "SQL AST: ") || s.best.MatchedPayload != tc.input {
			t.Errorf("%q => %+v, want %s", tc.input, s.best, tc.rule)
		}
	}
}

func TestSQLASTBenign(t *testing.T) {
	for _, v := range []string{"2 < 3 and 5 > 4", "SQL joins for beginners", "select a seat", "O'Reilly books", "D'Angelo", "What's new in CSS?", "coffee and tea", "a+b=c", "union was a great select", "john+or@var.es", "it's a cat and dog", "'hello' LIKE 'world'", "query Team($id: ID!) { team(id: $id) { name } }", "# Title\n- Read **this**", "theme=light; locale=zh_CN", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature", `{"true":false,"name":"O'Reilly"}`, `{"query":"query {viewer {id}}"}`, "'/* SELECT */'", "1=1", "TRUE", "2+2=4", "1 OR 1/0=3"} {
		var s scan
		s.sql(v)
		if s.best.Score != 0 {
			t.Errorf("%q => %+v", v, s.best)
		}
	}
}

func TestSQLASTGrammar(t *testing.T) {
	var buf [sqlMaxTokens]token
	stream := tokenizeSQL("/*!50000 SELECT*/ N'a''b',0b101,0x61,.5e+2 FROM t WHERE NOT x BETWEEN 1 AND 2 OR y IN (3,4) AND z IS NOT NULL UNION DISTINCT SELECT 1; EXEC proc", buf[:])
	p := sqlParser{tokens: stream.tokens}
	tree := p.parseStatement().(*sqlStackedStmt)
	u := tree.previous.(*sqlUnionStmt)
	q := u.left.(*sqlSelectStmt)
	or := q.where.(*sqlBinaryExpr)
	and := or.right.(*sqlBinaryExpr)
	if !stream.obfuscated || len(p.tokens) != 0 || tree.verb != "EXEC" || u.modifier != "DISTINCT" || len(q.columns) != 4 || or.op != "OR" || and.op != "AND" || and.right.(*sqlBinaryExpr).op != "IS NOT" {
		t.Fatalf("unexpected tree %+v, remaining %v", tree, p.tokens)
	}
	if or.left.(*sqlUnaryExpr).expr.(*sqlBetweenExpr).negated || len(and.left.(*sqlInExpr).values) != 2 {
		t.Fatal("predicate precedence")
	}
	for expr, want := range map[string]bool{"2+3*4=14": true, "(2+3)*4=14": false, "0b11=3": true, "0x61=97": true, "NOT 1=1": false, "CASE WHEN 1=0 THEN 3 ELSE 4 END=4": true, "2 BETWEEN 1 AND 3": true, "3 NOT IN (1,2)": true} {
		p.tokens = tokenizeSQL(expr, buf[:]).tokens
		if got := (sqlAnalysis{scan: &scan{}}).eval(p.parseStatement(), ""); got != sqlBool(want) || len(p.tokens) != 0 {
			t.Errorf("%q => %+v", expr, got)
		}
	}
}

func TestSQLASTBounds(t *testing.T) {
	v := strings.Repeat("(", 50*1024)
	var buf [sqlMaxTokens]token
	if len(tokenizeSQL(v, buf[:]).tokens) != sqlMaxTokens {
		t.Fatal("token limit")
	}
	var s scan
	start := time.Now()
	s.sql(v)
	elapsed := time.Since(start)
	t.Logf("50 KiB nested parentheses: %v", elapsed)
	if elapsed >= 5*time.Millisecond || s.best.Score != 0 {
		t.Fatalf("elapsed %v, finding %+v", elapsed, s.best)
	}
	for _, prefix := range []string{"NOT ", "f(", "CASE WHEN ", "1 IN (", "- ", "1+"} {
		s.sql(strings.Repeat(prefix, 50000))
	}
}

func BenchmarkSQL(b *testing.B) {
	for _, tc := range []struct{ name, value string }{
		{"Benign", "coffee and tea"}, {"Nested", "1' AND (SELECT CASE WHEN (1=1) THEN SLEEP(5) ELSE 0 END)--"}, {"Union", "1 UNION ALL SELECT NULL,table_name FROM information_schema.tables"}, {"Parens50KiB", strings.Repeat("(", 50*1024)}, {"Comments50KiB", strings.Repeat("/**/", 12800)}, {"Word50KiB", strings.Repeat("a", 50*1024)},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				var s scan
				s.sql(tc.value)
			}
		})
	}
}

func TestSQLDialectLexer(t *testing.T) {
	for _, tc := range []struct {
		input string
		kind  tokenKind
	}{
		{"$$Mixed ' text$$", literal}, {"$tag_1$abc$tag_1$", literal}, {"$a$unclosed", literal},
		{"@var", ident}, {"@@SPID", ident}, {"@@servername", ident}, {"V$VERSION", word},
		{"1st", word}, {"2nd", word}, {"4g", word}, {"2e-6", number}, {"1.2E+2", number},
		{"x'00ff'", literal}, {"B'010'", literal}, {"/*outer/*inner*/end*/", comment},
	} {
		got, rest := lexSQL(tc.input)
		if got.k != tc.kind || rest != "" {
			t.Errorf("%q => %+v, rest %q", tc.input, got, rest)
		}
	}
	for _, expr := range []string{"$$a$$=$tag$a$tag$", "x'61'=97", "b'101'=5", "1.5e2=150", "NOT 0", "!0", "TRUE XOR FALSE"} {
		var buf [sqlMaxTokens]token
		p := sqlParser{tokens: tokenizeSQL(expr, buf[:]).tokens}
		if got := (sqlAnalysis{scan: &scan{}}).eval(p.parseStatement(), ""); got != sqlBool(true) || len(p.tokens) != 0 {
			t.Errorf("%s => %+v, rest %v", expr, got, p.tokens)
		}
	}
}

func TestSQLDialectProbes(t *testing.T) {
	for score, inputs := range map[int][]string{
		88: {"' ORDER BY 1--", "1) GROUP BY 1,2#", "1 ORDER BY 10--", "1 ORDER BY 2 DESC,1 ASC--", "1 LIMIT 3 OFFSET 1#", "1' LIMIT 1--"},
		90: {"1' HAVING 1=1--", "1 ORDER BY (SELECT 1)--", "' GROUP BY CASE WHEN id>1 THEN 2 ELSE 1 END#",
			"user='alice' OR 1=1--", "1) OR (1=1", "' OR 'a' LIKE 'a", "1' RLIKE '^.*'", "' REGEXP '.*$'", "' LIKE '%'", "' OR NOT 0--", "' OR !0--", "1 XOR 1=1", "OR/**/1=1",
			"1' db_name()", "1' randomblob(2)", "SELECT VERSION()", "SELECT LOAD_FILE('/etc/passwd')", "SELECT PG_SLEEP(5)", "1 OR $$a$$=$t$a$t$", "1 OR X'41'=x'41'", "1 OR B'01'=1", "1 OR 1e2=100", "1 OR 'a' REGEXP 'a'", "1' SYS.DATABASES",
			"randomblob(1000000)", "zeroblob(1e7)", "generate_series(1,1000000)", "1' AND RANDOMBLOB(1)", "(SELECT ZEROBLOB(1))", "(SELECT GENERATE_SERIES(1,5))"},
		92: {"DECLARE @v int SET @v=1", "1 DECLARE @p varchar(5) EXEC @p", "DECLARE @n int SELECT @n"},
		95: {"INTO OUTFILE '/tmp/f'", "SELECT 1 INTO DUMPFILE 'f'", "SELECT x FROM y INTO OUTFILE 'f'", "'; WAITFOR DELAY '0:0:5'--", "1 WAITFOR DELAY '0:0:5'", "WAITFOR TIME '12:00:00'", "; WAITFOR TIME '12:00:00'",
			"UNION (SELECT 1,2)", "UNION ALL (SELECT @@version)", "O'Reilly' UNION SELECT 1,2--", "1)) UNION SELECT 1,2--", "; SELECT SLEEP(5)", "UN/*a/*b*/c*/ION", "S/**/EL/**/ECT", "/*!50000UNION*/ SELECT 1",
			"a'b'c'd' UNION SELECT 1--", `a"b"c"d" UNION SELECT 1--`},
	} {
		for _, input := range inputs {
			checkSQLScore(t, input, score)
		}
	}
	for _, verb := range strings.Fields("MERGE REPLACE TRUNCATE CALL COPY PREPARE") {
		checkSQLScore(t, "1; "+verb+" t", 95)
	}
	for _, fn := range strings.Fields("SLEEP BENCHMARK PG_SLEEP DBMS_PIPE.RECEIVE_MESSAGE DBMS_LOCK.SLEEP EXTRACTVALUE UPDATEXML GTID_SUBSET GTID_SUBTRACT XMLTYPE UTL_HTTP.REQUEST UTL_INADDR.GET_HOST_NAME UTL_INADDR.GET_HOST_ADDRESS CTXSYS.DRITHSX.SN ORDSYS.ORD_DICOM.GETMAPPINGXPATH DB_NAME SUSER_SNAME LOAD_FILE PG_READ_FILE PG_LS_DIR LOAD_EXTENSION XP_CMDSHELL SP_OACREATE SP_EXECUTESQL LO_IMPORT LO_EXPORT") {
		checkSQLScore(t, strings.ToLower(fn)+"(1)", 90)
	}
	for _, name := range strings.Fields("INFORMATION_SCHEMA.TABLES PG_CATALOG PG_SHADOW PG_USER SYS.DATABASES SYS.TABLES SYSOBJECTS SYSCOLUMNS MASTER..SYSDATABASES MASTER.DBO.SYSDATABASES [master]..[sysdatabases] MSDB..SYSJOBS SQLITE_MASTER SQLITE_SCHEMA ALL_TABLES USER_TABLES V$VERSION @@VERSION @@DATADIR @@SPID @@SERVERNAME") {
		checkSQLScore(t, "select * from "+strings.ToLower(name), 90)
		checkSQLScore(t, name, 0)
	}
	for _, fn := range strings.Fields("IF IIF ELT MAKE_SET EXPORT_SET JSON_EXTRACT JSON_DEPTH JSON_KEYS SUBSTRING SUBSTR MID ASCII ORD CHAR CHR HEX UNHEX CONCAT CONCAT_WS GROUP_CONCAT CAST CONVERT COALESCE IFNULL NULLIF VERSION DATABASE SCHEMA USER CURRENT_USER SYSTEM_USER SQLITE_VERSION EXP") {
		checkSQLScore(t, "1 AND "+strings.ToLower(fn)+"(x)=2", 90)
		checkSQLScore(t, fn+"(x)", 0)
	}
}

func checkSQLScore(t *testing.T, input string, want int) {
	t.Helper()
	var s scan
	s.sql(input)
	if s.best.Score != want {
		t.Errorf("%q => %+v, want %d", input, s.best, want)
	}
}

func TestSQLDialectBenign(t *testing.T) {
	for _, v := range []string{"D'or 1st parfume", "O'Reilly books", "D'Angelo", "What's new in CSS?", "it's or not", "don't and won't", "2 < 3 and 5 > 4", "a+b=c", "x=1", "page=2&sort=price&order=desc", "union was a great select", "select a seat", "SQL joins for beginners", "如何学习MySQL索引优化", "john+or@var.es", "coffee and tea", "order by date", "order by price", "group by category", "; set x", "choose a row; select a seat", "order by 1", "limit 10", "randomblob(10)", "generate_series(1,10)", "zeroblob(5)", "'order by price'", "$$UNION SELECT 1$$"} {
		checkSQLScore(t, v, 0)
	}
}

func BenchmarkSQLAdversarial50KiB(b *testing.B) {
	for _, tc := range []struct{ name, prefix, unit string }{
		{"Quotes", "", "'\""}, {"Dollar", "", "$tag$"}, {"NestedComment", "", "/*"},
		{"Arithmetic", "", "1+"}, {"Mixed", "", "ab'cd\""},
		{"LongSuffix", "a'b'c'd'e\"f\"g\"h\"", "/**/"},
		{"CommentSuffix", strings.Repeat("' OR ", 4) + strings.Repeat("\" OR ", 4), "/* x */"},
	} {
		v := (tc.prefix + strings.Repeat(tc.unit, 50*1024/len(tc.unit)+1))[:50*1024]
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				var s scan
				s.sql(v)
			}
		})
	}
}

func TestSQLQuoteCandidateAllocations(t *testing.T) {
	if n := testing.AllocsPerRun(100, func() {
		for _, v := range []string{"Reilly books", " or 1=1", "db_name()", "UN/**/ION", "STRING_WITH_32_CHARACTERS_123456"} {
			_ = sqlQuoteCandidate(v)
		}
	}); n != 0 {
		t.Fatalf("quote prefilter allocated %v times", n)
	}
}
