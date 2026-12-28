package semantic

import (
	"slices"
	"strings"
)

const (
	sqlEditorMaxBytes  = 4096
	sqlEditorMaxTokens = 192
	sqlEditorMaxDepth  = 8
)

// safeSQLEditorValue is evidence for an explicitly configured text editor,
// never a general SQL safety check or permission to execute the value.
// Share the detector's lexer and cursor, but not its error recovery: neither
// discarded comments nor a partial parse can establish a complete statement.
func safeSQLEditorValue(v string) bool {
	if len(v) == 0 || len(v) > sqlEditorMaxBytes {
		return false
	}
	if startsSummary(strings.TrimLeft(v, " \t\r\n")) {
		return summaryPage(v)
	}
	var buf [sqlEditorMaxTokens]token
	tokens := sqlEditorTokens(v, &buf)
	// Parameters and conditional measures always need full report evidence.
	if slices.ContainsFunc(tokens, sqlDocumentParameter) || hasCategoryMeasure(tokens) {
		return !sensitiveText(v) && sqlDocumentQuery(tokens)
	}
	p := sqlParser{tokens: tokens}
	var ok bool
	switch {
	case p.eat("SELECT"):
		ok = p.editorSelect(0)
		if !ok || len(p.tokens) != 0 {
			// Report-only syntax must still be bound to a complete projection.
			// An outer page has its own independent proof of the inner scope.
			return !sensitiveText(v) && (sqlDocumentQuery(tokens) || summaryPageTokens(tokens, false))
		}
	case p.eat("CASE"):
		ok = p.editorCase(0)
	default:
		ok = p.editorRelation(0, true)
	}
	return ok && len(p.tokens) == 0
}

// Both editor grammars must consume the same complete, bounded token stream.
// Callers check the byte budget before allocating the scratch buffer.
// Never return a partially scanned prefix.
func sqlEditorTokens(v string, buf *[sqlEditorMaxTokens]token) []token {
	input := v
	var style byte
	n := 0
	for {
		v = strings.TrimLeft(v, " \t\r\n")
		if v == "" {
			break
		}
		if n == len(buf) {
			return nil
		}
		var incomplete bool
		t, rest := scanSQLToken(v, &incomplete)
		if t.text == "?" || t.text == ":" {
			if style != 0 && style != v[0] {
				return nil
			}
			style = v[0]
			var ok bool
			t, rest, ok = scanSQLDocumentParameter(v)
			if !ok {
				return nil
			}
		} else if incomplete || !sqlEditorToken(t) {
			return nil
		}
		// An ordering direction cannot stand in for a missing column
		// or alias. Keep quoted identifiers and the general lexer intact.
		if t.k == word && (t.text == "ASC" || t.text == "DESC") {
			t.k = keyword
		}
		buf[n] = t
		n++
		v = rest
	}
	if style != 0 && sensitiveText(input) {
		return nil
	}
	return buf[:n]
}

// Accept ordinary decimal numbers, simple names and short quoted text.
// Reject alternate encodings, session variables and system namespaces even
// when they occur in an alias or a qualified name.
func sqlEditorToken(t token) bool {
	w := t.text
	switch t.k {
	case number:
		return len(w) <= 20 && digit(w[0]) && digit(w[len(w)-1]) && !strings.ContainsAny(w, "eExXbB")
	case literal:
		if len(w) < 2 || len(w) > 258 || w[0] != '\'' || w[len(w)-1] != '\'' || strings.Contains(w, "--") {
			return false
		}
		for i := 1; i < len(w)-1; i++ {
			if !nameByte(w[i]) && !strings.ContainsRune(" .,:-'", rune(w[i])) {
				return false
			}
		}
		return true
	case ident, word:
		if t.k == ident {
			// Validate quoted identifiers before applying Unicode case folding.
			if len(w) > 66 || w[0] == '@' {
				return false
			}
			for i := 1; i < len(w)-1; i++ {
				if !nameByte(w[i]) {
					return false
				}
			}
		}
		w = sqlName(w)
		if w == "" || len(w) > 64 || digit(w[0]) || sqlKeyword(w) || sqlMetadata(w) || sqlDangerousCall(w) {
			return false
		}
		for i := 0; i < len(w); i++ {
			if !nameByte(w[i]) {
				return false
			}
		}
		switch w {
		case "SYS", "MASTER", "MSDB", "MYSQL", "PERFORMANCE_SCHEMA", "USER", "SYSTEM_USER",
			"SESSION_USER", "DATABASE", "SCHEMA", "VERSION", "INTERSECT", "EXCEPT", "WITH", "FOR":
			return false
		}
		return !strings.HasPrefix(w, "PG_") && !strings.HasPrefix(w, "SQLITE_") && !strings.HasPrefix(w, "CURRENT_")
	case keyword:
		switch w {
		case "SELECT", "DISTINCT", "FROM", "WHERE", "JOIN", "ON", "AS", "CASE", "WHEN", "THEN", "ELSE", "END",
			"AND", "IS", "NOT", "NULL", "TRUE", "FALSE", "IN", "BETWEEN", "GROUP", "HAVING", "ORDER", "BY", "LIMIT", "OFFSET":
			return true
		}
	case operator, punct:
		switch w {
		case "(", ")", ",", ".", "+", "-", "*", "=", "!=", "<>", "<", "<=", ">", ">=":
			return true
		}
	}
	return false
}

func (p *sqlParser) editorLiteral() bool {
	if p.peek() == "-" {
		if len(p.tokens) < 2 || p.tokens[1].k != number {
			return false
		}
		p.pop()
	} else if p.eat("TRUE") || p.eat("FALSE") || p.eat("NULL") {
		return true
	}
	if len(p.tokens) == 0 || (p.tokens[0].k != number && p.tokens[0].k != literal) {
		return false
	}
	p.pop()
	return true
}

// Only one qualifier, without implicit schema or catalog components.
func (p *sqlParser) editorColumn() (qualifier string, ok bool) {
	first := p.peek()
	if !p.relationName() {
		return "", false
	}
	if !p.eat(".") {
		return "", true
	}
	return sqlName(first), p.relationName()
}

// No constant predicates, disjunctions, subqueries, or pattern matching.
// A comparison between two columns must join distinct qualified sources.
func (p *sqlParser) editorPredicates(clause string) bool {
	for {
		left, ok := p.editorColumn()
		if !ok || !p.editorComparison(clause, left) {
			return false
		}
		if !p.eat("AND") {
			return true
		}
	}
}

func (p *sqlParser) editorComparison(clause, left string) bool {
	switch p.pop() {
	case "IS":
		p.eat("NOT")
		return p.eat("NULL") || p.eat("TRUE") || p.eat("FALSE")
	case "IN":
		if !p.eat("(") || !p.editorLiteral() {
			return false
		}
		for p.eat(",") {
			if !p.editorLiteral() {
				return false
			}
		}
		return p.eat(")")
	case "BETWEEN":
		return p.editorLiteral() && p.eat("AND") && p.editorLiteral()
	case "=", "<>", "!=", ">", "<", ">=", "<=":
		if clause == "WHERE" && len(p.tokens) > 0 && sqlDocumentParameter(p.tokens[0]) {
			p.pop()
			return true
		}
		if p.editorLiteral() {
			return true
		}
		right, ok := p.editorColumn()
		return clause == "ON" && ok && left != "" && right != "" && left != right
	}
	return false
}

func (p *sqlParser) editorCase(depth int) bool {
	if depth >= sqlEditorMaxDepth {
		return false
	}
	simple := p.peek() != "WHEN"
	if simple {
		if _, ok := p.editorColumn(); !ok {
			return false
		}
	}
	if !p.eat("WHEN") {
		return false
	}
	for {
		if simple {
			if !p.editorLiteral() {
				return false
			}
		} else if !p.editorPredicates("WHEN") {
			return false
		}
		if !p.eat("THEN") || !p.editorValue(depth+1) {
			return false
		}
		if !p.eat("WHEN") {
			break
		}
	}
	if p.eat("ELSE") && !p.editorValue(depth+1) {
		return false
	}
	return p.eat("END")
}

func (p *sqlParser) editorValue(depth int) bool {
	for {
		switch {
		case p.eat("CASE"):
			if !p.editorCase(depth) {
				return false
			}
		case len(p.tokens) > 1 && p.tokens[1].text == "(":
			name := p.pop()
			switch name {
			case "COUNT", "SUM", "AVG", "MIN", "MAX", "LOWER", "UPPER", "ABS":
			default:
				return false
			}
			p.pop()
			if name != "COUNT" || !(p.eat("*") || p.eat("1")) {
				distinct := sqlDistinctMeasure(name) && p.eat("DISTINCT")
				if _, ok := p.editorColumn(); !ok {
					return false
				}
				if !distinct && aggregateArithmetic(name, p.peek()) {
					p.pop()
					if _, ok := p.editorColumn(); !ok {
						return false
					}
				}
			}
			if !p.eat(")") {
				return false
			}
		case p.editorLiteral():
		default:
			if _, ok := p.editorColumn(); !ok {
				return false
			}
		}
		if !p.eat("+") && !p.eat("-") && !p.eat("*") {
			return true
		}
	}
}

// A measure may combine two columns, for example a quantity and rate.
// Keep this separate from the general expression parser: there is no
// nesting, expression chain, placeholder or literal inside the measure.
func aggregateArithmetic(name, op string) bool {
	return (name == "SUM" || name == "AVG") && (op == "*" || op == "+" || op == "-")
}

// The detector accepts a recoverable expression after FROM. Here even a
// nested derived table must be a complete SELECT with its own alias.
func (p *sqlParser) editorSource(depth int) bool {
	if p.eat("(") {
		if depth >= sqlEditorMaxDepth || !p.eat("SELECT") || !p.editorSelect(depth+1) || !p.eat(")") {
			return false
		}
		alias, valid := p.tableAlias()
		return alias && valid
	}
	if _, ok := p.editorColumn(); !ok {
		return false
	}
	explicit := p.eat("AS")
	return p.relationName() || !explicit
}

func (p *sqlParser) editorRelation(depth int, standalone bool) bool {
	derived := p.peek() == "("
	if !p.editorSource(depth) {
		return false
	}
	joined := false
	for {
		before := len(p.tokens)
		qualified, ok := p.joinOperator()
		if !ok {
			return before == len(p.tokens) && (!standalone || derived || joined)
		}
		if !p.editorSource(depth) {
			return false
		}
		joined = true
		if !qualified {
			continue
		}
		if p.eat("USING") {
			if !p.columnNames() {
				return false
			}
		} else if !p.eat("ON") || !p.editorPredicates("ON") {
			return false
		}
	}
}

func (p *sqlParser) editorSelect(depth int) bool {
	p.eat("DISTINCT")
	wildcard := p.eat("*")
	if !wildcard {
		for {
			if !p.editorValue(depth) || p.eat("AS") && !p.relationName() {
				return false
			}
			if !p.eat(",") {
				break
			}
		}
	}
	if !p.eat("FROM") {
		return !wildcard
	}
	if !p.editorRelation(depth, false) || p.eat("WHERE") && !p.editorPredicates("WHERE") {
		return false
	}
	for _, clause := range []string{"GROUP", "ORDER"} {
		if !p.eat(clause) {
			continue
		}
		if !p.eat("BY") {
			return false
		}
		for {
			if _, ok := p.editorColumn(); !ok {
				return false
			}
			if clause == "ORDER" && !p.eat("ASC") {
				p.eat("DESC")
			}
			if !p.eat(",") {
				break
			}
		}
	}
	if p.eat("LIMIT") {
		return p.editorPageNumber() != ""
	}
	return true
}

func (p *sqlParser) editorPageNumber() string {
	if len(p.tokens) == 0 || p.tokens[0].k != number || len(p.peek()) > 6 || strings.Contains(p.peek(), ".") {
		return ""
	}
	return p.pop()
}
