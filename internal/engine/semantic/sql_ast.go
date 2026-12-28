package semantic

import (
	"math"
	"strconv"
	"strings"
)

type tokenKind byte

const (
	word tokenKind = iota
	keyword
	ident
	number
	literal
	operator
	comment
	punct
)

type token struct {
	k    tokenKind
	text string
}

const (
	sqlMaxTokens = 512
	sqlMaxDepth  = 24
)

func sqlVerb(w string) bool {
	switch w {
	case "DROP", "DELETE", "INSERT", "UPDATE", "ALTER", "CREATE", "EXEC", "EXECUTE", "WAITFOR", "DECLARE", "PRAGMA", "ATTACH",
		"TRUNCATE", "PREPARE", "COPY", "REPLACE", "MERGE", "CALL":
		return true
	}
	return false
}
func sqlKeyword(w string) bool {
	switch w {
	case "SELECT", "GRANT", "REVOKE", "SHOW", "DESCRIBE", "EXPLAIN", "USE", "HANDLER", "DEALLOCATE", "DO", "TIME":
		return true
	case "UNION", "ALL", "DISTINCT", "FROM", "WHERE", "HAVING", "GROUP", "ORDER", "BY", "LIMIT", "OFFSET", "INTO", "OUTFILE", "DUMPFILE", "DELAY", "CASE", "WHEN", "THEN", "ELSE", "END", "EXISTS", "IN", "BETWEEN", "LIKE", "RLIKE", "REGEXP", "IS", "NULL", "NOT", "AND", "OR", "XOR", "TRUE", "FALSE", "CAST", "CONVERT", "AS", "JOIN", "ON", "SET", "VALUES", "BEGIN", "COMMIT", "ROLLBACK", "SLEEP", "BENCHMARK", "LOAD_FILE", "INFORMATION_SCHEMA", "PG_SLEEP", "EXTRACTVALUE", "UPDATEXML", "DBMS_PIPE":
		return true
	}
	return sqlVerb(w)
}

// lexSQL consumes one token. Fold identifiers only, preserving literal contents.
func lexSQL(v string) (token, string) {
	var incomplete bool
	return scanSQLToken(v, &incomplete)
}

func scanSQLToken(v string, incomplete *bool) (token, string) {
	c := v[0]
	i, k := 1, punct
	switch {
	case c == '$':
		if i < len(v) && (alpha(v[i]) || v[i] == '_') {
			for i < len(v) && nameByte(v[i]) {
				i++
			}
		}
		if i < len(v) && v[i] == '$' {
			i++
			// Consume unmatched bodies once, avoiding repeated suffix searches.
			k = literal
			if end := strings.Index(v[i:], v[:i]); end >= 0 {
				i = 2*i + end
			} else {
				*incomplete = true
				i = len(v)
			}
		} else {
			i = 1
		}
	case c == '@':
		if i < len(v) && v[i] == '@' {
			i++
		}
		if i < len(v) && nameByte(v[i]) {
			for i < len(v) && nameByte(v[i]) {
				i++
			}
			return token{ident, strings.ToUpper(v[:i])}, v[i:]
		}
		i = 1
	case c == '\'' || c == '"' || c == '`' || c == '[' || (c|32 == 'n' || c|32 == 'x' || c|32 == 'b') && len(v) > 1 && v[1] == '\'':
		k = literal
		if c == '[' {
			c = ']'
			k = ident
		} else if c == '`' {
			k = ident
		} else if alpha(c) {
			i++
			c = '\''
		}
		for i < len(v) {
			i++
			if v[i-1] == '\\' && i < len(v) {
				i++
				continue
			}
			if v[i-1] == c {
				if i == len(v) || v[i] != c {
					return token{k, v[:i]}, v[i:]
				}
				i++
			}
		}
		*incomplete = true
	case alpha(c) || c == '_':
		for i < len(v) && (nameByte(v[i]) || v[i] == '$') {
			i++
		}
		if i > 64 {
			return token{word, v[:i]}, v[i:]
		}
		w := strings.ToUpper(v[:i])
		k = word
		if sqlKeyword(w) {
			k = keyword
		}
		return token{k, w}, v[i:]
	case digit(c) || c == '.' && len(v) > 1 && digit(v[1]):
		k = number
		if c == '0' && len(v) > 2 && (v[1]|32 == 'x' || v[1]|32 == 'b') {
			base := v[1] | 32
			j := 2
			for j < len(v) {
				x := v[j]
				if !(x == '0' || x == '1' || base == 'x' && (digit(x) || x|32 >= 'a' && x|32 <= 'f')) {
					break
				}
				j++
			}
			if j > 2 {
				i = j
				break
			}
		}
		for i < len(v) && digit(v[i]) {
			i++
		}
		if c != '.' && i < len(v) && v[i] == '.' {
			i++
			for i < len(v) && digit(v[i]) {
				i++
			}
		}
		if i < len(v) && v[i]|32 == 'e' {
			j := i + 1
			if j < len(v) && (v[j] == '+' || v[j] == '-') {
				j++
			}
			if j < len(v) && digit(v[j]) {
				for j < len(v) && digit(v[j]) {
					j++
				}
				i = j
			}
		}
		// Digits glued directly to letters (e.g. "1st", "2nd", "4g") are
		// alphanumeric words/ordinals, never standalone numeric SQL literals.
		if i < len(v) && (alpha(v[i]) || v[i] == '_') {
			for i < len(v) && nameByte(v[i]) {
				i++
			}
			k = word
		}
	case strings.HasPrefix(v, "/*"):
		k = comment
		i = 2
		for depth := 1; depth > 0 && i < len(v); {
			if i+1 < len(v) && v[i] == '/' && v[i+1] == '*' {
				depth++
				i += 2
			} else if i+1 < len(v) && v[i] == '*' && v[i+1] == '/' {
				depth--
				i += 2
			} else {
				i++
			}
		}
	case c == '#' || strings.HasPrefix(v, "--"):
		k = comment
		i = len(v)
		if end := strings.IndexAny(v, "\r\n"); end >= 0 {
			i = end
		}
	case strings.IndexByte("=<>!|&+-*/%~^:", c) >= 0:
		k = operator
		if strings.HasPrefix(v, "<=>") || strings.HasPrefix(v, "->>") {
			i = 3
		} else if len(v) > 1 {
			switch v[:2] {
			case "!=", "<>", "<=", ">=", "||", "&&", "<<", ">>", "::", "->":
				i = 2
			}
		}
	}
	return token{k, v[:i]}, v[i:]
}

type sqlStream struct {
	tokens               []token
	obfuscated, trailing bool
	incomplete           bool
}

// Executable comments are a single bounded inner stream, never recursively
// preprocessed. Ordinary comments separate complete words but can split names.
func tokenizeSQL(v string, buf []token) sqlStream {
	var trailing int
	return tokenizeSQLPass(v, buf, &trailing)
}

// All quote passes end at the same byte. Reuse a known trailing comment
// suffix only at an exact token boundary outside executable comments.
func tokenizeSQLPass(v string, buf []token, trailing *int) sqlStream {
	out := sqlStream{tokens: buf[:0]}
	lastEnd := len(v)
	var resume string
	var live, join bool
	for len(out.tokens) < sqlMaxTokens {
		if v == "" {
			if !live {
				break
			}
			v, resume, live = resume, "", false
			join = true
			continue
		}
		if !live && len(v) == *trailing {
			out.trailing = true
			break
		}
		if v[0] <= ' ' {
			join = false
			v = v[1:]
			continue
		}
		// Adjacent empty comments all have the same separator semantics.
		if strings.HasPrefix(v, "/**/") {
			for strings.HasPrefix(v, "/**/") {
				v = v[4:]
			}
			out.trailing, join = true, true
			continue
		}
		t, next := scanSQLToken(v, &out.incomplete)
		v = next
		if t.k == comment {
			if !live && strings.HasPrefix(t.text, "/*!") && strings.HasSuffix(t.text, "*/") && len(t.text) >= 5 {
				live = true
				lastEnd = len(v)
				resume = v
				v = strings.TrimLeft(t.text[3:len(t.text)-2], "0123456789")
			} else {
				out.trailing = true
			}
			join = strings.HasPrefix(t.text, "/*")
			continue
		}
		out.trailing = false
		if !live {
			lastEnd = len(v)
		}
		if live && (t.text == "SELECT" || t.text == "UNION" || sqlVerb(t.text)) {
			out.obfuscated = true
		}
		if n := len(out.tokens); join && n > 0 && (t.k == word || t.k == keyword) {
			prev := &out.tokens[n-1]
			if (prev.k == word || prev.k == keyword) && len(prev.text)+len(t.text) <= 32 {
				w := prev.text + t.text
				if sqlKeyword(w) || prev.k == word && t.k == word {
					prev.text = w
					if sqlKeyword(w) {
						prev.k = keyword
						out.obfuscated = true
					}
					join = false
					continue
				}
			}
		}
		join = false
		out.tokens = append(out.tokens, t)
	}
	if v == "" && !live && out.trailing && lastEnd > 0 {
		*trailing = lastEnd
	}
	return out
}

type sqlNode interface{ sqlAST() }
type sqlSelectStmt struct {
	columns       []sqlNode
	implicitAlias bool
	from, where   sqlNode
}
type sqlClause struct {
	previous sqlNode
	kind     string
	items    []sqlNode
}

func (*sqlClause) sqlAST() {}

type sqlUnionStmt struct {
	left, right sqlNode
	modifier    string
}
type sqlStackedStmt struct {
	previous, next sqlNode
	verb           string
}
type sqlBinaryExpr struct {
	op          string
	left, right sqlNode
}
type sqlUnaryExpr struct {
	op   string
	expr sqlNode
}
type sqlCallExpr struct {
	name string
	args []sqlNode
}
type sqlCaseExpr struct {
	operand   sqlNode
	branches  []sqlBranch
	otherwise sqlNode
}
type sqlBranch struct{ when, then sqlNode }
type sqlBetweenExpr struct {
	expr, low, high sqlNode
	negated         bool
}
type sqlInExpr struct {
	expr    sqlNode
	values  []sqlNode
	negated bool
}
type sqlSubqueryExpr struct{ query sqlNode }
type sqlParameter struct{}
type sqlLiteral struct{ token }
type sqlIdent struct{ name string }

func (*sqlSelectStmt) sqlAST()   {}
func (*sqlUnionStmt) sqlAST()    {}
func (*sqlStackedStmt) sqlAST()  {}
func (*sqlBinaryExpr) sqlAST()   {}
func (*sqlUnaryExpr) sqlAST()    {}
func (*sqlCallExpr) sqlAST()     {}
func (*sqlCaseExpr) sqlAST()     {}
func (*sqlBetweenExpr) sqlAST()  {}
func (*sqlInExpr) sqlAST()       {}
func (*sqlSubqueryExpr) sqlAST() {}
func (*sqlParameter) sqlAST()    {}
func (*sqlLiteral) sqlAST()      {}
func (*sqlIdent) sqlAST()        {}

type sqlParser struct {
	tokens          []token
	depth           int
	incomplete      bool
	boundParameters bool
}

// Recover incomplete fragments for the existing anchored rules, but do not
// let a missing closing delimiter establish a standalone expression.
func (p *sqlParser) closeParen() {
	if !p.eat(")") {
		p.incomplete = true
	}
}

func (p *sqlParser) required(x sqlNode) sqlNode {
	if x == nil {
		p.incomplete = true
	}
	return x
}

func (p *sqlParser) peek() string {
	if len(p.tokens) == 0 {
		return ""
	}
	return p.tokens[0].text
}
func (p *sqlParser) pop() string {
	w := p.peek()
	if w != "" {
		p.tokens = p.tokens[1:]
	}
	return w
}
func (p *sqlParser) eat(w string) bool {
	if p.peek() != w {
		return false
	}
	p.pop()
	return true
}

func (p *sqlParser) parseStatement() sqlNode {
	var n sqlNode
	if p.eat("SELECT") {
		n = p.parseSelect()
	} else if !sqlClauseStart(p.peek()) {
		n = p.parseOrExpr()
	}
	for {
		switch {
		case sqlClauseStart(p.peek()):
			kind := p.pop()
			c := &sqlClause{previous: n, kind: kind}
			switch kind {
			case "ORDER", "GROUP":
				if !p.eat("BY") {
					return n
				}
				for {
					item := p.parseOrExpr()
					if item == nil {
						break
					}
					c.items = append(c.items, item)
					if !p.eat("ASC") {
						p.eat("DESC")
					}
					if !p.eat(",") {
						break
					}
				}
			case "LIMIT":
				c.items = []sqlNode{p.parseOrExpr()}
				if p.eat(",") || p.eat("OFFSET") {
					c.items = append(c.items, p.parseOrExpr())
				}
			case "WHERE", "HAVING":
				c.items = []sqlNode{p.parseOrExpr()}
			case "INTO":
				if (p.peek() != "OUTFILE" && p.peek() != "DUMPFILE") || len(p.tokens) < 2 || p.tokens[1].k != literal {
					return n
				}
				c.kind = p.pop()
				c.items = []sqlNode{p.parsePrimary()}
			case "WAITFOR":
				if (p.peek() != "DELAY" && p.peek() != "TIME") || len(p.tokens) < 2 || p.tokens[1].k != literal {
					return n
				}
				p.pop()
				c.items = []sqlNode{p.parsePrimary()}
			case "DECLARE":
				if !strings.HasPrefix(p.peek(), "@") {
					return n
				}
				for _, t := range p.tokens[1:] {
					switch t.text {
					case "EXEC", "EXECUTE", "SET", "SELECT":
						return c
					case "DECLARE":
						return n
					}
				}
				return n
			}
			n = c
		case p.eat("UNION"):
			p.eat("+")
			mod := ""
			if p.peek() == "ALL" || p.peek() == "DISTINCT" {
				mod = p.pop()
			}
			parens := 0
			for parens < sqlMaxDepth && p.eat("(") {
				parens++
			}
			if !p.eat("SELECT") {
				return n
			}
			n = &sqlUnionStmt{n, p.parseSelect(), mod}
			for parens > 0 && p.eat(")") {
				parens--
			}
		case p.eat(";"):
			verb := p.peek()
			var next sqlNode
			if p.eat("SELECT") {
				// A semicolon also separates ordinary English instructions.
				q := p.parseSelect()
				if !sqlQueryShape(q) {
					return n
				}
				next = q
			} else if sqlVerb(verb) {
				p.pop()
				next = p.parseOrExpr()
			} else {
				return n
			}
			n = &sqlStackedStmt{n, next, verb}
		default:
			return n
		}
	}
}
func sqlClauseStart(w string) bool {
	switch w {
	case "ORDER", "GROUP", "HAVING", "WHERE", "LIMIT", "INTO", "WAITFOR", "DECLARE":
		return true
	}
	return false
}
func sqlQueryShape(q *sqlSelectStmt) bool {
	if q.from != nil || q.where != nil || len(q.columns) > 1 {
		return true
	}
	if len(q.columns) == 0 {
		return false
	}
	if id, ok := q.columns[0].(*sqlIdent); ok {
		return id.name == "*" || sqlMetadata(id.name) || strings.HasPrefix(id.name, "@")
	}
	return true
}

func (p *sqlParser) parseSelect() *sqlSelectStmt {
	s := &sqlSelectStmt{}
	if !p.eat("ALL") {
		p.eat("DISTINCT")
	}
	for {
		x := p.required(p.parseOrExpr())
		if x == nil {
			break
		}
		if p.peek() == "OVER" {
			if _, call := x.(*sqlCallExpr); call {
				x = p.windowClause(x)
			}
		}
		s.columns = append(s.columns, x)
		if p.eat("AS") {
			if !p.relationName() {
				p.incomplete = true
			}
		} else if len(p.tokens) > 0 && (p.tokens[0].k == word || p.tokens[0].k == ident) {
			// A lone numeric projection followed by an implicit alias
			// can also be a natural-language selection instruction.
			s.implicitAlias = true
			p.pop()
		}
		if !p.eat(",") {
			break
		}
	}
	if p.eat("FROM") {
		s.from = p.required(p.parsePrimary())
		if _, valid := p.tableAlias(); !valid {
			p.incomplete = true
		}
	}
	if p.eat("WHERE") {
		s.where = p.required(p.parseOrExpr())
	}
	return s
}

// A window belongs to its call, not to an implicit alias. Commit only
// a complete list of simple column keys. Otherwise keep the original
// cursor so recovery can still inspect every expression independently.
func (p *sqlParser) windowClause(call sqlNode) sqlNode {
	q := *p
	if !q.eat("OVER") || !q.eat("(") {
		return call
	}
	c := &sqlClause{previous: call, kind: "OVER"}
	for _, part := range [...]string{"PARTITION", "ORDER"} {
		if !q.eat(part) {
			continue
		}
		if !q.eat("BY") {
			return call
		}
		for {
			before := q.tokens
			qualifier, ok := q.editorColumn()
			if !ok {
				return call
			}
			name := sqlName(before[len(before)-len(q.tokens)-1].text)
			if qualifier != "" {
				name = qualifier + "." + name
			}
			c.items = append(c.items, &sqlIdent{name})
			if part == "ORDER" && !q.eat("ASC") {
				q.eat("DESC")
			}
			if !q.eat(",") {
				break
			}
		}
	}
	if !q.eat(")") {
		return call
	}
	p.tokens = p.tokens[len(p.tokens)-len(q.tokens):]
	return c
}

// Left-associative productions consume chains iteratively. A missing left
// operand is intentional for fragments starting with a boolean connective.
func (p *sqlParser) chain(next func() sqlNode, ops ...string) sqlNode {
	n := next()
	for {
		op := p.peek()
		matched := false
		for _, w := range ops {
			if w == op {
				matched = true
				break
			}
		}
		if !matched {
			return n
		}
		p.required(n)
		p.pop()
		r := next()
		if r == nil {
			p.incomplete = true
			return n
		}
		n = &sqlBinaryExpr{op, n, r}
	}
}
func (p *sqlParser) parseOrExpr() sqlNode  { return p.chain(p.parseAndExpr, "OR", "||", "XOR") }
func (p *sqlParser) parseAndExpr() sqlNode { return p.chain(p.parseNotExpr, "AND", "&&") }
func (p *sqlParser) parseNotExpr() sqlNode {
	if p.peek() == "NOT" || p.peek() == "!" {
		if p.depth >= sqlMaxDepth {
			return nil
		}
		p.depth++
		op := p.pop()
		x := p.required(p.parseNotExpr())
		p.depth--
		return &sqlUnaryExpr{op, x}
	}
	return p.parseCmpExpr()
}
func (p *sqlParser) parseCmpExpr() sqlNode {
	n := p.parseAddExpr()
	neg := p.eat("NOT")
	op := p.peek()
	switch op {
	case "BETWEEN":
		p.pop()
		low := p.required(p.parseAddExpr())
		if !p.eat("AND") {
			p.incomplete = true
			return n
		}
		return &sqlBetweenExpr{p.required(n), low, p.required(p.parseAddExpr()), neg}
	case "IN":
		p.pop()
		if !p.eat("(") || p.depth >= sqlMaxDepth {
			p.incomplete = true
			return n
		}
		p.depth++
		var values []sqlNode
		if p.peek() == "SELECT" {
			values = []sqlNode{&sqlSubqueryExpr{p.parseStatement()}}
		} else {
			values = p.list()
		}
		p.closeParen()
		p.depth--
		if len(values) == 0 {
			p.incomplete = true
		}
		return &sqlInExpr{p.required(n), values, neg}
	case "=", "!=", "<>", "<=>", "<", "<=", ">", ">=", "LIKE", "RLIKE", "REGEXP", "IS":
		p.pop()
		// The strict report grammar has already validated each binding.
		// Consume it as an unknown value, so a following ')' closes its
		// predicate instead of starting a new recovery fragment.
		if p.boundParameters && !neg {
			if _, column := n.(*sqlIdent); column && p.boundComparison() {
				return &sqlBinaryExpr{op, n, &sqlParameter{}}
			}
		}
		if op == "IS" && p.eat("NOT") {
			op = "IS NOT"
		}
		if neg {
			op = "NOT " + op
		}
		return &sqlBinaryExpr{op, p.required(n), p.required(p.parseAddExpr())}
	}
	if neg {
		p.incomplete = true
	}
	return n
}
func (p *sqlParser) parseAddExpr() sqlNode {
	return p.chain(p.parseMulExpr, "+", "-", "|", "^", "<<", ">>")
}
func (p *sqlParser) parseMulExpr() sqlNode {
	return p.chain(p.parsePrimary, "*", "/", "%", "&", "::", "->", "->>")
}
func (p *sqlParser) list() []sqlNode {
	var args []sqlNode
	for {
		x := p.parseOrExpr()
		if x == nil {
			if len(args) > 0 {
				p.incomplete = true
			}
			break
		}
		args = append(args, x)
		if !p.eat(",") && !p.eat("AS") {
			break
		}
	}
	return args
}
func sqlName(w string) string {
	if len(w) > 1 && (w[0] == '[' && w[len(w)-1] == ']' || w[0] == '`' && w[len(w)-1] == '`') {
		return strings.ToUpper(w[1 : len(w)-1])
	}
	return w
}
func (p *sqlParser) parsePrimary() sqlNode {
	if len(p.tokens) == 0 || p.depth >= sqlMaxDepth {
		return nil
	}
	p.depth++
	defer func() { p.depth-- }()
	t := p.tokens[0]
	switch t.text {
	case "(", "EXISTS":
		exists := p.eat("EXISTS")
		if !p.eat("(") {
			return nil
		}
		sub := p.peek() == "SELECT"
		x := p.required(p.parseStatement())
		p.closeParen()
		if sub {
			x = &sqlSubqueryExpr{x}
		}
		if exists {
			return &sqlUnaryExpr{"EXISTS", x}
		}
		return x
	case "CASE":
		p.pop()
		x := &sqlCaseExpr{}
		// Simple CASE compares a single expression with each alternative.
		// Do not swallow the rest of a sentence containing the word "case".
		if p.peek() != "WHEN" {
			trial := *p
			x.operand = trial.parseOrExpr()
			if x.operand == nil || trial.peek() != "WHEN" {
				return nil
			}
			// Commit only the cursor and status. Copying a saved parser
			// back through *p makes the entire token buffer escape.
			p.tokens = p.tokens[len(p.tokens)-len(trial.tokens):]
			p.incomplete = trial.incomplete
		}
		for p.eat("WHEN") {
			cond := p.parseOrExpr()
			if !p.eat("THEN") {
				return nil
			}
			result := p.parseOrExpr()
			if cond == nil || result == nil {
				p.incomplete = true
			}
			x.branches = append(x.branches, sqlBranch{cond, result})
		}
		if p.eat("ELSE") {
			x.otherwise = p.parseOrExpr()
			if x.otherwise == nil {
				p.incomplete = true
			}
		}
		if !p.eat("END") || len(x.branches) == 0 {
			return nil
		}
		return x
	case "+", "-", "~":
		return &sqlUnaryExpr{p.pop(), p.required(p.parsePrimary())}
	case "TRUE", "FALSE", "NULL":
		p.pop()
		return &sqlLiteral{t}
	case "OR", "AND", "XOR", "UNION", "SELECT", "FROM", "WHERE", "WHEN", "THEN", "ELSE", "END", "AS", "HAVING", "BETWEEN", "IN", "LIKE", "RLIKE", "REGEXP", "IS":
		return nil
	case "*":
		return &sqlIdent{p.pop()}
	}
	if t.k == number || t.k == literal {
		p.pop()
		return &sqlLiteral{t}
	}
	if t.k != word && t.k != keyword && t.k != ident {
		return nil
	}
	name := sqlName(p.pop())
	if p.peek() == "." {
		var qualified strings.Builder
		qualified.WriteString(name)
		for p.eat(".") {
			qualified.WriteByte('.')
			if p.eat(".") {
				qualified.WriteByte('.')
			}
			if len(p.tokens) == 0 || (p.tokens[0].k != word && p.tokens[0].k != keyword && p.tokens[0].k != ident && p.peek() != "*") {
				p.incomplete = true
				break
			}
			qualified.WriteString(sqlName(p.pop()))
		}
		name = qualified.String()
	}
	if !p.eat("(") {
		return &sqlIdent{name}
	}
	// DISTINCT is an aggregate modifier, not a positional argument.
	// Check the whole column production before consuming it. Keep the
	// usual recovery path for malformed or more complex expressions.
	if p.peek() == "DISTINCT" && sqlDistinctMeasure(name) {
		trial := *p
		trial.pop()
		if _, ok := trial.editorColumn(); ok && trial.peek() == ")" {
			p.pop()
		}
	}
	args := p.list()
	p.closeParen()
	return &sqlCallExpr{name, args}
}

func sqlDistinctMeasure(name string) bool {
	return name == "COUNT" || name == "SUM" || name == "AVG"
}

// Unknown is distinct from SQL NULL. Never execute calls or guess database
// coercions, collations or regular expression semantics.
type sqlValue struct {
	kind byte
	num  float64
	str  string
}

func sqlBool(b bool) sqlValue {
	if b {
		return sqlValue{kind: 'b', num: 1}
	}
	return sqlValue{kind: 'b'}
}
func sqlNumber(f float64) sqlValue {
	if math.IsInf(f, 0) || math.IsNaN(f) {
		return sqlValue{}
	}
	return sqlValue{kind: 'n', num: f}
}
func sqlConstant(t token) sqlValue {
	s := t.text
	switch s {
	case "TRUE", "FALSE":
		return sqlBool(s == "TRUE")
	case "NULL":
		return sqlValue{kind: '0'}
	}
	if t.k == literal {
		if s[0] == '$' {
			end := strings.IndexByte(s[1:], '$') + 2
			if end < 2 || len(s) < 2*end || !strings.HasSuffix(s, s[:end]) {
				return sqlValue{}
			}
			return sqlValue{kind: 's', str: s[end : len(s)-end]}
		}
		if s[0]|32 == 'x' || s[0]|32 == 'b' {
			if len(s) < 4 || len(s) > 67 || s[len(s)-1] != 39 {
				return sqlValue{}
			}
			base := 16
			if s[0]|32 == 'b' {
				base = 2
			}
			n, err := strconv.ParseUint(s[2:len(s)-1], base, 64)
			if err != nil {
				return sqlValue{}
			}
			return sqlNumber(float64(n))
		}
		if s[0] == 'N' || s[0] == 'n' {
			s = s[1:]
		}
		q := s[:1]
		s = s[1:]
		s = strings.TrimSuffix(s, q)
		s = strings.ReplaceAll(s, q+q, q)
		return sqlValue{kind: 's', str: strings.ReplaceAll(s, "\\"+q, q)}
	}
	if len(s) > 128 {
		return sqlValue{}
	}
	if len(s) > 2 && s[0] == '0' && (s[1]|32 == 'x' || s[1]|32 == 'b') {
		n, err := strconv.ParseUint(s, 0, 64)
		if err == nil {
			return sqlNumber(float64(n))
		}
	} else if n, err := strconv.ParseFloat(s, 64); err == nil {
		return sqlNumber(n)
	}
	return sqlValue{}
}
func sqlFold(op string, a, b sqlValue) sqlValue {
	if a.kind == 0 || b.kind == 0 {
		return sqlValue{}
	}
	if op == "IS" || op == "IS NOT" || op == "<=>" {
		return sqlBool((a == b) != (op == "IS NOT"))
	}
	if a.kind != b.kind || a.kind == '0' {
		return sqlValue{}
	}
	if a.kind == 'n' {
		switch op {
		case "+":
			return sqlNumber(a.num + b.num)
		case "-":
			return sqlNumber(a.num - b.num)
		case "*":
			return sqlNumber(a.num * b.num)
		case "/":
			return sqlNumber(a.num / b.num)
		case "%":
			return sqlNumber(math.Mod(a.num, b.num))
		case "&":
			return sqlNumber(float64(int64(a.num) & int64(b.num)))
		case "|":
			return sqlNumber(float64(int64(a.num) | int64(b.num)))
		case "^":
			return sqlNumber(float64(int64(a.num) ^ int64(b.num)))
		}
	}
	less := a.num < b.num || a.str < b.str
	switch op {
	case "=":
		return sqlBool(a == b)
	case "!=", "<>":
		return sqlBool(a != b)
	case "<":
		return sqlBool(less)
	case ">":
		return sqlBool(!less && a != b)
	case ">=":
		return sqlBool(!less)
	case "<=":
		return sqlBool(less || a == b)
	case "REGEXP", "RLIKE", "NOT REGEXP", "NOT RLIKE":
		if a.kind == 's' && !strings.ContainsAny(b.str, `.^$*+?()[]{}|\`) && strings.Contains(a.str, b.str) {
			return sqlBool(!strings.HasPrefix(op, "NOT "))
		}
	case "LIKE", "NOT LIKE":
		if a.kind == 's' && !strings.ContainsAny(b.str, "%_\\") {
			return sqlBool((a == b) == (op == "LIKE"))
		}
	case "AND", "&&":
		return sqlBool(a.num != 0 && b.num != 0)
	case "OR", "||":
		return sqlBool(a.num != 0 || b.num != 0)
	case "XOR":
		return sqlBool((a.num != 0) != (b.num != 0))
	}
	return sqlValue{}
}
