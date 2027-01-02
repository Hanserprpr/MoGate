package semantic

import (
	"regexp"
	"strings"
)

func alpha(c byte) bool    { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func digit(c byte) bool    { return c >= '0' && c <= '9' }
func nameByte(c byte) bool { return alpha(c) || digit(c) || c == '_' }
func sameOperand(a, b string) bool {
	normalize := func(v string) string {
		v = strings.Trim(v, "'\"")
		if len(v) == 0 || !digit(v[0]) {
			return v
		}
		if strings.Contains(v, ".") {
			v = strings.TrimSuffix(strings.TrimRight(v, "0"), ".")
		}
		return strings.TrimLeft(v, "0")
	}
	return normalize(a) == normalize(b)
}

var sqlUnsafe = regexp.MustCompile(`(?i)\b(union|select|drop|insert|update|delete|sleep|benchmark|waitfor|exec|having|group\s+by|order\s+by|into\s+outfile|load_file|information_schema|(or|and)\s+(true|not\s+false)|or\s+[0-9]+)\b|--|/\*|[#;]`)
var prose = regexp.MustCompile(`^[\pL\pN_][\pL\pN_ .,?!'’:\-]*$`)
var quoteLogic = regexp.MustCompile(`(?i)\b(and|or|not)\b`)

var emailLocal = regexp.MustCompile(`^[a-zA-Z0-9_-]+(?:[.+ ][a-zA-Z0-9_-]+)*$`)
var englishWords = regexp.MustCompile(`^[A-Za-z]+(?: +[A-Za-z]+)+[.?!]?$`)
var selectionSentence = regexp.MustCompile(`^[A-Za-z]+(?:(?:[ \t]+|-)[A-Za-z]+)*[.?!]$`)

// A recovery parse can mistake two ordinary words for a column and its
// implicit alias. A bare FROM target can consume at most a name and one
// alias. Require an entire sentence with surplus words, no other SQL
// structure, and no ambiguous comment, quote, qualifier or expression.
func sqlSelectionProse(q *sqlSelectStmt, text string, xmlEnvelope bool) bool {
	if !q.implicitAlias || len(q.columns) != 1 || q.where != nil || len(text) > 512 {
		return false
	}
	if _, ok := q.columns[0].(*sqlIdent); !ok {
		return false
	}
	if _, ok := q.from.(*sqlIdent); !ok {
		return false
	}
	if xmlEnvelope {
		// A markup boundary is not part of the sentence. Mixed XML,
		// attributes or malformed markup cannot establish this proof.
		_, text = singleXMLText(text)
	}
	text = strings.Trim(text, " \t")
	if !selectionSentence.MatchString(text) {
		return false
	}
	selectAt, fromAt, n := -1, -1, 0
	for w := range strings.FieldsSeq(strings.ToUpper(text[:len(text)-1])) {
		switch w {
		case "SELECT":
			if selectAt != -1 {
				return false
			}
			selectAt = n
		case "FROM":
			if selectAt < 0 || fromAt != -1 || n != selectAt+3 {
				return false
			}
			fromAt = n
		case "FOR", "WITH", "LOCK", "FETCH", "WINDOW", "QUALIFY", "FORMAT", "TABLESAMPLE", "INTERSECT", "EXCEPT":
			return false
		default:
			if sqlKeyword(w) || sqlMetadata(w) || sqlDangerousCall(w) {
				return false
			}
		}
		n++
	}
	return fromAt >= 0 && n-fromAt-1 > 2
}

// Require a positive witness for the broad UNION ... SELECT CRS match.
// Only ordinary words may intervene, never SQL modifiers or clauses.
func VerifySafe942190(v string) bool {
	if !englishWords.MatchString(v) {
		return false
	}
	union, selectAt := -1, -1
	for i, w := range strings.Fields(strings.ToUpper(strings.TrimRight(v, ".?!"))) {
		switch w {
		case "UNION":
			if union >= 0 {
				return false
			}
			union = i
		case "SELECT":
			if union < 0 || i <= union+1 || selectAt >= 0 {
				return false
			}
			selectAt = i
		default:
			switch w {
			case "WHERE", "GROUP", "ORDER", "BY", "INTO", "OUTFILE", "LIMIT", "OFFSET", "JOIN", "LIKE", "AS", "WITH", "INTERSECT", "EXCEPT":
				return false
			}
			if sqlKeyword(w) {
				return false
			}
		}
	}
	return selectAt >= 0
}

func VerifySafe942100(val string) bool {
	v := strings.TrimSpace(decode(val))
	if v == "" || suspicious(v) {
		return false
	}
	if sqlUnsafe.MatchString(v) {
		return VerifySafe942190(v)
	}
	if local, host, ok := strings.Cut(v, "@"); ok {
		return len(local) <= 64 && len(host) <= 253 && emailLocal.MatchString(local) && domain.MatchString(host)
	}
	var probe scan
	probe.sql(v)
	if probe.best.Score != 0 {
		return false
	}
	if prose.MatchString(v) {
		return !strings.Contains(v, "'") || !quoteLogic.MatchString(v)
	}
	// Only alternating operands and operators. Reject equality of identical
	// terms even when no SQL boolean connective precedes it.
	rest := strings.ToUpper(v)
	operand := true
	var last, op string
	for rest != "" {
		t, next := lexSQL(rest)
		rest = strings.TrimSpace(next)
		if operand {
			if t.text == "NOT" {
				continue
			}
			if t.k != number && t.k != word {
				return false
			}
			if (op == "=" || op == "<=" || op == ">=") && sameOperand(last, t.text) {
				return false
			}
			last = t.text
		} else {
			switch t.text {
			case "<", "<=", ">", ">=", "=", "+", "-", "*", "/", "AND", "OR":
				op = t.text
			default:
				return false
			}
		}
		operand = !operand
	}
	return !operand
}

type sqlAnalysis struct {
	scan                *scan
	payload             string
	wholeExpr           bool
	closedReportLiteral bool
}

func (a sqlAnalysis) hit(rule, msg string, score int) {
	a.scan.hit("SQLi", "sem-sqli-"+rule, "SQL AST: "+msg, a.payload, score)
}

func (s *scan) sql(v string) {
	a := sqlAnalysis{scan: s, payload: v}
	var buf [sqlMaxTokens]token
	scratch := buf[:]
	// A question review must also inspect content beyond the usual
	// token budget. One token consumes at least one input byte.
	if s.questionText != "" && len(v) > sqlMaxTokens {
		if len(v) > documentBytes {
			s.signals++
			return
		}
		scratch = make([]token, len(v))
	}
	var trailing int
	var starts [9]int
	count := 1
	for _, q := range [...]byte{'\'', '"'} {
		start := 0
		for range 4 {
			i := strings.IndexByte(v[start:], q)
			if i < 0 {
				break
			}
			start += i + 1
			starts[count] = start
			count++
		}
	}
	for pass, start := range starts[:count] {
		if s.best.Score >= 95 {
			return
		}
		if pass != 0 && !sqlQuoteCandidate(v[start:]) {
			continue
		}
		stream := tokenizeSQLPass(v[start:], scratch, &trailing)
		p := sqlParser{tokens: stream.tokens, incomplete: stream.incomplete}
		// A verified XML wrapper has only plain element names around
		// this same text. Only a fully parsed report can bind parameters.
		// Ordinary input and quote passes stay unchanged.
		p.boundParameters = pass == 0 &&
			(s.editor == reportDocument || s.editor == labelReport || s.editor == sqlEditor)
		// A quote opening a field name or an ordinary quoted string is not
		// evidence of a breakout. Require a plausible SQL continuation.
		if pass != 0 && !stream.obfuscated && !sqlBreakout(p.tokens) {
			continue
		}
		if stream.obfuscated {
			a.hit("obfuscated", "CommentObfuscation", 95)
		}
		// A speculative scan after the closing quote of a verified
		// literal still examines every node. Only a numeric page limit
		// already consumed by the document grammar has a known owner.
		a.closedReportLiteral = pass != 0 && v[start-1] == '\'' &&
			s.reportLiteralEnd(v, start)
		breakout := pass != 0
		for len(p.tokens) > 0 {
			if p.eat(")") {
				breakout = sqlBreakout(p.tokens)
				continue
			}
			before := len(p.tokens)
			n := p.parseStatement()
			anchor := ""
			if breakout {
				anchor = "Breakout"
			} else if stream.trailing && len(p.tokens) == 0 {
				anchor = "Comment"
			}
			// Only the first, untruncated parse of a whole value can establish
			// context on its own. A recovered fragment in prose cannot.
			first := pass == 0 && before == len(stream.tokens) && before < sqlMaxTokens && !p.incomplete
			a.wholeExpr = first && len(p.tokens) == 0
			if s.questionText != "" && pass == 0 && anchor == "" && s.questionPair(n, v) {
				continue
			}
			a.eval(n, anchor)
			if first && len(p.tokens) != 0 {
				// Parse the remaining table grammar on a copy. The normal
				// scan still evaluates all later tokens and their exceptions.
				switch p.relationSuffix(n) {
				case sqlDerived:
					a.hit("subquery", "DerivedTable", 90)
				case sqlJoined:
					a.hit("relation", "JoinedTable", 90)
				}
			}
			if len(p.tokens) == before {
				p.pop()
			}
			breakout = false
		}
	}
}

// Reject ordinary words before lexing the remainder of a quoted field.
// Use stack scratch for ASCII folding. Comments may still splice the word.
func sqlQuoteCandidate(v string) bool {
	for len(v) > 0 && v[0] <= ' ' {
		v = v[1:]
	}
	if len(v) == 0 {
		return false
	}
	if !alpha(v[0]) && v[0] != '_' {
		return true
	}
	var folded [32]byte
	i := 0
	for i < len(v) && (nameByte(v[i]) || v[i] == '$') {
		if i == len(folded) {
			return false
		}
		c := v[i]
		if c >= 'a' && c <= 'z' {
			c -= 32
		}
		folded[i] = c
		i++
	}
	w := string(folded[:i])
	return sqlKeyword(w) || sqlCallCandidate(w) || sqlMetadata(w) ||
		strings.HasPrefix(v[i:], "/*") || strings.HasPrefix(v[i:], ".") ||
		i == 1 && i < len(v) && v[i] == '\''
}

func sqlBreakout(ts []token) bool {
	if len(ts) == 0 {
		return false
	}
	w := ts[0].text
	if sqlLogical(w) || w == "SELECT" || sqlVerb(w) || sqlClauseStart(w) || sqlMetadata(w) ||
		strings.HasPrefix(w, "@@") || sqlCallCandidate(w) && len(ts) > 1 && ts[1].text == "(" {
		return true
	}
	if len(ts) > 1 && ts[1].text == "." && (ts[0].k == word || ts[0].k == ident) {
		return true
	}
	switch w {
	case ")", "(", ";", "UNION", "NOT", "EXISTS", "CASE", "=", "!=", "<>", "<", ">", "<=", ">=", "<=>", "LIKE", "RLIKE", "REGEXP":
		return true
	}
	return len(ts) > 1 && (ts[0].k == number || ts[0].k == literal || ts[0].k == keyword) && (ts[1].k == operator || ts[1].text == "(")
}

func sqlLogical(op string) bool {
	switch op {
	case "OR", "AND", "XOR", "||", "&&":
		return true
	}
	return false
}

func sqlMetadata(name string) bool {
	base, _, _ := strings.Cut(name, ".")
	switch base {
	case "INFORMATION_SCHEMA", "PG_CATALOG", "PG_SHADOW", "PG_USER", "SYSOBJECTS", "SYSCOLUMNS", "SQLITE_MASTER", "SQLITE_SCHEMA", "ALL_TABLES", "USER_TABLES", "V$VERSION", "@@VERSION", "@@DATADIR", "@@SERVERNAME", "@@SPID":
		return true
	}
	switch name {
	case "SYS.DATABASES", "SYS.TABLES", "MASTER..SYSDATABASES", "MASTER.DBO.SYSDATABASES", "MSDB..SYSJOBS":
		return true
	}
	return false
}

func sqlDangerousCall(name string) bool {
	switch name {
	case "SLEEP", "BENCHMARK", "PG_SLEEP", "DBMS_PIPE.RECEIVE_MESSAGE", "DBMS_LOCK.SLEEP",
		"EXTRACTVALUE", "UPDATEXML", "GTID_SUBSET", "GTID_SUBTRACT", "XMLTYPE", "UTL_HTTP.REQUEST",
		"UTL_INADDR.GET_HOST_NAME", "UTL_INADDR.GET_HOST_ADDRESS", "CTXSYS.DRITHSX.SN",
		"ORDSYS.ORD_DICOM.GETMAPPINGXPATH", "DB_NAME", "SUSER_SNAME", "LOAD_FILE", "PG_READ_FILE",
		"PG_LS_DIR", "LOAD_EXTENSION", "XP_CMDSHELL", "SP_OACREATE", "SP_EXECUTESQL", "LO_IMPORT", "LO_EXPORT":
		return true
	}
	return false
}

func sqlCallCandidate(name string) bool {
	return sqlConditional(name) || sqlDangerousCall(name) || name == "RANDOMBLOB" || name == "ZEROBLOB" || name == "GENERATE_SERIES"
}

func sqlConditional(name string) bool {
	switch name {
	case "IF", "IIF", "ELT", "MAKE_SET", "EXPORT_SET", "JSON_EXTRACT", "JSON_DEPTH", "JSON_KEYS",
		"SUBSTRING", "SUBSTR", "MID", "ASCII", "ORD", "CHAR", "CHR", "HEX", "UNHEX", "CONCAT", "CONCAT_WS",
		"GROUP_CONCAT", "CAST", "CONVERT", "COALESCE", "IFNULL", "NULLIF", "VERSION", "DATABASE", "SCHEMA",
		"USER", "CURRENT_USER", "SYSTEM_USER", "SQLITE_VERSION", "EXP":
		return true
	}
	return false
}

// eval carries the context down the tree and folds values on the way back.
// Only predicates in an injection context can contribute a boolean finding.
func (a sqlAnalysis) eval(n sqlNode, anchor string) sqlValue {
	var v sqlValue
	switch x := n.(type) {
	case *sqlClause:
		a.eval(x.previous, anchor)
		switch x.kind {
		case "OUTFILE", "DUMPFILE":
			a.hit("file", "IntoFile", 95)
		case "WAITFOR":
			a.hit("blind", "WaitFor", 95)
		case "DECLARE":
			a.hit("declare", "DeclareVariable", 92)
		case "WHERE", "HAVING":
			a.eval(x.items[0], x.kind)
		case "OVER":
			for _, key := range x.items {
				a.eval(key, anchor)
			}
		case "ORDER", "GROUP", "LIMIT":
			for _, item := range x.items {
				val := a.eval(item, anchor)
				if anchor == "Breakout" || anchor == "Comment" {
					switch item.(type) {
					case *sqlCaseExpr, *sqlSubqueryExpr:
						a.hit("clause", "ClauseProbe", 90)
					default:
						if val.kind == 'n' && !(x.kind == "LIMIT" && a.closedReportLiteral) {
							a.hit("clause", "ColumnOrLimitProbe", 88)
						}
					}
				}
			}
		}
	case *sqlSelectStmt:
		if (anchor == "Breakout" || anchor == "Comment") && sqlQueryShape(x) {
			a.hit("select", "SelectProbe", 88)
		}
		if len(x.columns) > 0 && x.from != nil && (anchor != "" || a.wholeExpr || !sqlSelectionProse(x, a.payload, a.scan.xmlEnvelope)) {
			a.hit("select", "SelectFrom", 88)
		}
		for _, c := range x.columns {
			a.eval(c, "SELECT")
		}
		a.eval(x.from, "FROM")
		a.eval(x.where, "WHERE")
	case *sqlUnionStmt:
		a.hit("union", "UnionSelect", 95)
		a.eval(x.left, "")
		a.eval(x.right, "")
	case *sqlStackedStmt:
		a.hit("stacked", "StackedQuery", 95)
		a.eval(x.previous, "")
		a.eval(x.next, "")
	case *sqlSubqueryExpr:
		a.eval(x.query, "")
		q, selectStmt := x.query.(*sqlSelectStmt)
		if anchor != "" || a.wholeExpr && selectStmt && !q.implicitAlias && sqlQueryShape(q) {
			a.hit("subquery", "Subquery", 90)
		}
	case *sqlCaseExpr:
		operand := a.eval(x.operand, "")
		known := true
		for _, b := range x.branches {
			cond := a.eval(b.when, "")
			if x.operand != nil {
				cond = sqlFold("=", operand, cond)
			}
			val := a.eval(b.then, "")
			predicate := cond.kind == 'b' || sqlPredicate(b.when) || x.operand != nil && b.when != nil
			if (anchor != "" && cond.kind == 'b') || (a.wholeExpr && b.then != nil && predicate) {
				a.hit("case", "CaseWhenInjection", 90)
			}
			if cond.kind == 0 {
				known = false
			}
			if known && cond.num != 0 {
				v = val
				known = false
			}
		}
		other := a.eval(x.otherwise, "")
		if known {
			v = other
		}
	case *sqlCallExpr:
		var args [3]sqlValue
		child := ""
		if anchor != "" {
			child = "operand"
		}
		for i, arg := range x.args {
			val := a.eval(arg, child)
			if i < len(args) {
				args[i] = val
			}
		}
		switch x.name {
		case "RANDOMBLOB", "ZEROBLOB", "GENERATE_SERIES":
			count := args[0].num
			if x.name == "GENERATE_SERIES" && len(x.args) >= 2 {
				step := 1.0
				if len(x.args) > 2 {
					step = args[2].num
				}
				count = 0
				if step != 0 && args[0].kind == 'n' && args[1].kind == 'n' {
					count = (args[1].num-args[0].num)/step + 1
				}
			}
			// Outside a query, require a large allocation or row count.
			const largeSQLRequest = 100_000
			if anchor != "" || count >= largeSQLRequest {
				a.hit("blind", "ResourceFunction", 90)
			}
		default:
			if sqlDangerousCall(x.name) {
				a.hit("blind", "BlindFunction", 90)
			} else if anchor != "" && sqlConditional(x.name) {
				a.hit("function", "BooleanFunction", 90)
			}
		}
	case *sqlIdent:
		if anchor != "" && (sqlMetadata(x.name) || strings.HasPrefix(x.name, "@@") || x.name == "CURRENT_USER" || x.name == "SYSTEM_USER") {
			a.hit("metadata", "SystemMetadata", 90)
		}
	case *sqlLiteral:
		v = sqlConstant(x.token)
		if sqlLogical(anchor) && v.kind == 'n' && (x.text == "1" || x.text == "0") {
			a.hit("tautology", "Tautology("+anchor+")", 90)
		}
	case *sqlUnaryExpr:
		v = a.eval(x.expr, anchor)
		switch x.op {
		case "NOT", "!":
			if v.kind == 'b' || v.kind == 'n' {
				v = sqlBool(v.num == 0)
			} else {
				v = sqlValue{}
			}
		case "-":
			v.num = -v.num
		case "~":
			if v.kind == 'n' {
				v = sqlNumber(float64(^int64(v.num)))
			}
		}
	case *sqlBinaryExpr:
		if sqlLogical(x.op) {
			l := a.eval(x.left, anchor)
			right := x.op
			// Two ordinary inequalities are a common math/search expression.
			if anchor == "" && sqlInequality(x.left) && sqlInequality(x.right) {
				right = ""
			}
			r := a.eval(x.right, right)
			return sqlFold(x.op, l, r)
		}
		child := ""
		if anchor != "" {
			child = "operand"
		}
		l := a.eval(x.left, child)
		r := a.eval(x.right, child)
		v = sqlFold(x.op, l, r)
		if anchor != "" && r.kind == 's' && sqlUniversalPattern(x.op, r.str) {
			a.hit("tautology", "PatternPredicate", 90)
		}

		if x.op == "LIKE" && l.kind == 's' && l == r {
			a.hit("tautology", "Tautology(LIKE)", 90)
		}
	case *sqlBetweenExpr:
		val := a.eval(x.expr, "")
		lo := a.eval(x.low, "")
		hi := a.eval(x.high, "")
		v = sqlFold("AND", sqlFold(">=", val, lo), sqlFold("<=", val, hi))
		if x.negated && v.kind == 'b' {
			v = sqlBool(v.num == 0)
		}
	case *sqlInExpr:
		val := a.eval(x.expr, "")
		known, match := len(x.values) > 0, false
		for _, item := range x.values {
			eq := sqlFold("=", val, a.eval(item, anchor))
			known = known && eq.kind == 'b'
			match = match || eq.num != 0
		}
		if known || match {
			v = sqlBool(match != x.negated)
		}
	}
	if anchor != "" && anchor != "operand" && anchor != "SELECT" && anchor != "FROM" && v.kind == 'b' {
		a.hit("tautology", "Tautology("+anchor+")", 90)
	}
	return v
}

// A complete CASE expression can branch on row data that the constant
// folder cannot evaluate. Require an actual predicate, not adjacent words.
func sqlPredicate(n sqlNode) bool {
	switch x := n.(type) {
	case *sqlBinaryExpr:
		switch x.op {
		case "AND", "OR", "XOR", "&&", "||":
			return sqlPredicate(x.left) && sqlPredicate(x.right)
		case "IS", "IS NOT":
			// Ordinary "is" followed by another word is not a SQL predicate.
			r, ok := x.right.(*sqlLiteral)
			return x.left != nil && ok && (r.text == "TRUE" || r.text == "FALSE" || r.text == "NULL")
		case "=", "!=", "<>", "<=>", "<", "<=", ">", ">=", "LIKE", "NOT LIKE":
			return x.left != nil && x.right != nil
		}
	case *sqlUnaryExpr:
		return (x.op == "NOT" || x.op == "!") && sqlPredicate(x.expr)
	case *sqlBetweenExpr:
		return x.expr != nil && x.low != nil && x.high != nil
	case *sqlInExpr:
		return x.expr != nil && len(x.values) > 0
	}
	return false
}

func sqlInequality(n sqlNode) bool {
	if x, ok := n.(*sqlBinaryExpr); ok {
		switch x.op {
		case "<", "<=", ">", ">=":
			return true
		}
	}
	return false
}

// Recognize universal patterns without compiling attacker-controlled regexes.
func sqlUniversalPattern(op, pattern string) bool {
	switch op {
	case "LIKE":
		return pattern != "" && strings.Trim(pattern, "%") == ""
	case "RLIKE", "REGEXP":
		return strings.TrimSuffix(strings.TrimPrefix(pattern, "^"), "$") == ".*"
	}
	return false
}
