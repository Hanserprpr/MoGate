package semantic

import (
	"slices"
	"strings"
)

func startsSummary(value string) bool {
	return len(value) > 4 && foldPrefix(value, "WITH") && strings.ContainsRune(" \t\r\n", rune(value[4]))
}

// A page over a grouped result may be written with one derived table or
// one nonrecursive named expression. Neither construct is evidence on its
// own. Bind the outer columns to the actual outputs of a restricted report;
// no expression, join or second data source is allowed in the outer query.
func summaryPage(value string) bool {
	if len(value) > sqlEditorMaxBytes || !strings.Contains(value, "(") || sensitiveText(value) {
		return false
	}
	value = strings.TrimLeft(value, " \t\r\n")
	named := startsSummary(value)
	if named {
		value = value[4:]
	} else if !foldPrefix(value, "SELECT") {
		return false
	}
	var buf [sqlEditorMaxTokens]token
	return summaryPageTokens(sqlEditorTokens(value, &buf), named)
}

func summaryPageTokens(tokens []token, named bool) bool {
	if len(tokens) == 0 || named && len(tokens) == sqlEditorMaxTokens {
		return false
	}
	// The inner SELECT is the only possible parenthesized query. Other
	// special presentations and conditionals require their own proof.
	for _, t := range tokens {
		if t.k == ident || sqlDocumentParameter(t) || t.k == literal && strings.Contains(t.text[1:len(t.text)-1], "'") {
			return false
		}
		switch t.text {
		case "CASE", "HAVING", "JOIN", "DISTINCT":
			return false
		}
	}
	var columns []token
	var source string
	p := sqlParser{tokens: tokens}
	if named {
		source = p.peek()
		if source == "RECURSIVE" || !p.relationName() || !p.eat("AS") {
			return false
		}
	} else {
		columns = p.pageColumns()
	}
	if !p.eat("(") || !p.eat("SELECT") {
		return false
	}
	depth := 1
	start := p.tokens
	for len(p.tokens) != 0 && depth != 0 {
		switch p.pop() {
		case "(":
			depth++
		case ")":
			depth--
		case "SELECT", "ORDER", "LIMIT":
			return false
		}
	}
	if depth != 0 {
		return false
	}
	inner := start[:len(start)-len(p.tokens)-1]
	from := slices.Index(inner, token{keyword, "FROM"})
	if from < 1 || from+1 >= len(inner) || named && inner[from+1].text == source {
		return false
	}
	report := newSQLScope()
	if !report.parse(inner[:from], inner[from+1:]) || !report.hasGroup || report.second != "" || report.duplicateOutput {
		return false
	}
	if named {
		columns = p.pageColumns()
		if !p.eat(source) {
			return false
		}
	} else {
		// A derived scope must be named explicitly, without a column list.
		if !p.eat("AS") {
			return false
		}
		source = p.peek()
		if !p.relationName() {
			return false
		}
	}
	return report.orderedPage(columns, source, &p)
}

func (p *sqlParser) pageColumns() []token {
	if !p.eat("SELECT") {
		return nil
	}
	i := slices.Index(p.tokens, token{keyword, "FROM"})
	if i < 1 {
		return nil
	}
	columns := p.tokens[:i]
	p.tokens = p.tokens[i+1:]
	return columns
}

// Show at least one dimension and order by a projected measure. A row cap
// and one or more simple sort keys must consume the rest of the input.
func (r sqlScope) orderedPage(columns []token, source string, tail *sqlParser) bool {
	for _, output := range r.outputs {
		if output.alias == "" || !output.expr.aggregate || r.labels[output.alias]&sqlInputName != 0 {
			return false
		}
	}
	outer := sqlDocumentSources{first: source}
	list := sqlParser{tokens: columns}
	shown := make(map[string]bool)
	var dimension bool
	for {
		col, ok := outer.column(&list)
		flags := r.labels[col.name]
		if !ok || shown[col.name] || flags&(sqlPlainOutput|sqlAliasedOutput) == 0 {
			return false
		}
		shown[col.name] = true
		dimension = dimension || flags&sqlAggregateOutput == 0
		if !list.eat(",") {
			break
		}
	}
	if len(list.tokens) != 0 || !dimension || !tail.eat("ORDER") || !tail.eat("BY") {
		return false
	}
	var measure bool
	for {
		col, ok := outer.column(tail)
		if !ok || !shown[col.name] {
			return false
		}
		shown[col.name] = false
		measure = measure || r.labels[col.name]&sqlAggregateOutput != 0
		if !tail.eat("ASC") {
			tail.eat("DESC")
		}
		if !tail.eat(",") {
			break
		}
	}
	return measure && tail.eat("LIMIT") && tail.reportPage(true) && len(tail.tokens) == 0
}
