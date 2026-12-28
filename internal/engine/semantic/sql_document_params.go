package semantic

import "strings"

// Unlike the editor lexer, the detection lexer keeps ':' and the name as
// separate tokens. A validated editor parameter never contains an expression.
func (p *sqlParser) boundComparison() bool {
	if p.eat("?") {
		return true
	}
	if len(p.tokens) >= 2 && p.peek() == ":" && p.tokens[1].k == word {
		p.tokens = p.tokens[2:]
		return true
	}
	return false
}

// A placeholder is one punctuation token retaining its exact spelling.
// It cannot act as a column, an alias, or an ordinary SQL literal.
func sqlDocumentParameter(t token) bool {
	return t.k == punct && (t.text == "?" || strings.HasPrefix(t.text, ":"))
}

// The editor lexer has already read a standalone '?' or ':'. A name
// must touch its colon. A closing parenthesis may finish a group of
// predicates. The report parser must account for every such delimiter.
func scanSQLDocumentParameter(v string) (token, string, bool) {
	rest := v[1:]
	if v[0] == ':' {
		if rest == "" || !alpha(rest[0]) {
			return token{}, "", false
		}
		var incomplete bool
		name, tail := scanSQLToken(rest, &incomplete)
		// Join modifiers are contextual keywords in the shared lexer.
		p := sqlParser{tokens: []token{name}}
		if incomplete || !p.relationName() || !sqlEditorToken(name) || sqlCallCandidate(name.text) ||
			name.text == "ASC" || name.text == "DESC" {
			return token{}, "", false
		}
		rest = tail
	}
	if rest != "" && !strings.ContainsRune(" \t\r\n)", rune(rest[0])) {
		return token{}, "", false
	}
	return token{punct, v[:len(v)-len(rest)]}, rest, true
}
