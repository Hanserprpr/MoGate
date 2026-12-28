package semantic

import "strings"

// safeSQLDocument supplies syntax evidence for a separately established
// editing context. A complete query alone cannot distinguish a document
// from executable input. Never use this predicate as a request exemption.
func safeSQLDocument(value string) bool {
	valid, _ := checkedSQLDocument(value)
	return valid
}

func checkedSQLDocument(value string) (valid, hasLabel bool) {
	if len(value) > sqlEditorMaxBytes || !foldPrefix(strings.TrimLeft(value, " \t\r\n"), "SELECT") || sensitiveText(value) {
		return false, false
	}
	var buf [sqlEditorMaxTokens]token
	return checkedSQLDocumentTokens(sqlEditorTokens(value, &buf))
}

func sqlDocumentQuery(tokens []token) bool {
	valid, _ := checkedSQLDocumentTokens(tokens)
	return valid
}

// The caller has already checked the field, byte limit and sensitivity.
// Share one complete token stream for both permitted SQL report shapes.
func reportKind(value string) editorKind {
	value = strings.TrimLeft(value, " \t\r\n")
	named := startsSummary(value)
	if named {
		value = value[4:]
	} else if !foldPrefix(value, "SELECT") {
		return noEditor
	}
	var buf [sqlEditorMaxTokens]token
	tokens := sqlEditorTokens(value, &buf)
	if !named {
		if valid, label := checkedSQLDocumentTokens(tokens); valid {
			if label {
				return labelReport
			}
			return reportDocument
		}
	}
	if strings.Contains(value, "(") && summaryPageTokens(tokens, named) {
		return pagedReport
	}
	return noEditor
}

// The automatic grammar admits only plain, single-quoted literals,
// without doubled quotes, comments or dialect escapes. An explicit
// editor is wider, so require the same strict proof for this check.
func (s *scan) reportLiteralEnd(text string, end int) bool {
	switch s.editor {
	case reportDocument, labelReport, pagedReport:
	case sqlEditor:
		value := text
		if s.xmlEnvelope {
			_, value = singleXMLText(text)
			if value == "" || !strings.Contains(text, value) {
				return false
			}
		}
		if len(value) > sqlEditorMaxBytes || sensitiveText(value) || reportKind(value) == noEditor {
			return false
		}
	default:
		return false
	}
	return strings.Count(text[:end], "'")%2 == 0
}

// Locate the two halves of a single flat SELECT. Parse the sources first
// so every expression and predicate can be checked against actual bindings.
// Neither half uses the detector's recovery or the broader editor grammar.
func checkedSQLDocumentTokens(tokens []token) (valid, hasLabel bool) {
	if len(tokens) == 0 || tokens[0].text != "SELECT" {
		return false, false
	}
	from := -1
	names := make(map[string]string)
	var quote byte
	var bare, parameterized bool
	for i := 1; i < len(tokens); i++ {
		t := tokens[i]
		switch t.text {
		case "SELECT":
			return false, false
		case "CASE":
			if hasLabel || from >= 0 {
				return false, false
			}
			hasLabel = true
		case "FROM":
			if from >= 0 {
				return false, false
			}
			from = i
		}
		switch t.k {
		case punct:
			parameterized = parameterized || sqlDocumentParameter(t)
		case literal:
			// Never depend on dialect-specific escapes.
			if strings.Contains(t.text[1:len(t.text)-1], "'") {
				return false, false
			}
		case ident:
			// The lexer allows only simple delimited ASCII identifiers.
			// Require the same delimiters and spelling for every occurrence.
			if quote == 0 {
				quote = t.text[0]
			} else if quote != t.text[0] {
				return false, false
			}
			name := sqlName(t.text)
			if prev := names[name]; prev != "" && prev != t.text {
				return false, false
			}
			names[name] = t.text
		case word:
			// DATE before a literal is a type, not a bare column name.
			if t.text == "DATE" && i+1 < len(tokens) && tokens[i+1].k == literal {
				continue
			}
			// Function names and JOIN modifiers are syntax, not bindings.
			if !bare && (i+1 == len(tokens) || tokens[i+1].text != "(") {
				p := sqlParser{tokens: tokens[i : i+1]}
				bare = p.relationName()
			}
		}
	}
	if from < 2 || bare && quote != 0 {
		return false, false
	}
	r := newSQLScope()
	// Only a complete, parameter-free top-level SELECT can use typed
	// dates. Inner scopes of summary pages retain the original grammar.
	r.allowCalendarFilter = !parameterized
	valid = r.parse(tokens[1:from], tokens[from+1:])
	return valid, valid && hasLabel
}

func (r sqlScope) parse(projection, source []token) bool {
	p := sqlParser{tokens: source}
	r.first = sqlDocumentSource(&p)
	if r.first == "" {
		return false
	}
	// Every part of a composite join key must connect the two sources.
	if p.peek() == "JOIN" || p.peek() == "INNER" || p.peek() == "LEFT" {
		if qualified, ok := p.joinOperator(); !ok || !qualified {
			return false
		}
		r.second = sqlDocumentSource(&p)
		if r.second == "" || r.first == r.second || !p.eat("ON") {
			return false
		}
		for {
			left, ok := r.column(&p)
			if !ok || !p.eat("=") {
				return false
			}
			right, ok := r.column(&p)
			if !ok || left.source == right.source {
				return false
			}
			r.labels[left.name] |= sqlInputName
			r.labels[right.name] |= sqlInputName
			if !p.eat("AND") {
				break
			}
		}
	}
	return r.report(projection, &p)
}

type sqlDocumentSources struct{ first, second string }

func sqlDocumentSource(p *sqlParser) string {
	name := p.peek()
	if !p.relationName() {
		return ""
	}
	explicit := p.eat("AS")
	alias := p.peek()
	if p.relationName() {
		return alias
	}
	if explicit {
		return ""
	}
	return name
}

type sqlDocumentColumn struct{ source, name string }

func (s sqlDocumentSources) column(p *sqlParser) (sqlDocumentColumn, bool) {
	original := p.tokens
	_, ok := p.editorColumn()
	if !ok {
		return sqlDocumentColumn{}, false
	}
	n := len(original) - len(p.tokens)
	if n == 1 {
		// These unqualified SQL value expressions are not bound inputs.
		switch original[0].text {
		case "LOCALTIME", "LOCALTIMESTAMP", "SYSDATE", "SYSTIMESTAMP":
			return sqlDocumentColumn{}, false
		}
		return sqlDocumentColumn{s.first, original[0].text}, s.second == ""
	}
	name := original[0].text
	return sqlDocumentColumn{name, original[n-1].text}, name == s.first || name == s.second
}

type sqlReport struct {
	sqlDocumentSources
	hasGroup        bool
	outputs         []sqlDocumentOutput
	duplicateOutput bool
}

// One scope per SELECT. Pass the two lookup tables by value so they stay
// local to the parse. A page can inspect the resulting report and labels,
// but the inner GROUP BY keys are only visible while checking its clauses.
type sqlScope struct {
	*sqlReport
	labels              sqlDocumentLabels
	group               sqlDocumentGroup
	allowCalendarFilter bool
}

func newSQLScope() sqlScope {
	return sqlScope{sqlReport: &sqlReport{}, labels: make(sqlDocumentLabels)}
}

// Resolve input names before exposing output aliases. Computed references
// in HAVING and ORDER BY must refer to expressions proved in the projection.
func (r sqlScope) report(projection []token, p *sqlParser) bool {
	filtered := p.eat("WHERE")
	if filtered && !r.filters(p, 0) {
		return false
	}
	if p.eat("GROUP") {
		r.hasGroup = true
		r.group = make(sqlDocumentGroup)
		if !p.eat("BY") || !r.groupBy(p) {
			return false
		}
	}
	if !r.projection(projection) {
		return false
	}
	if p.eat("HAVING") && (r.group == nil || !r.having(p)) {
		return false
	}
	ordered := p.eat("ORDER")
	simple := r.second == "" && r.group == nil
	if simple && !ordered {
		return false
	}
	var byCalculation bool
	var sortKeys []token
	if ordered {
		if !p.eat("BY") {
			return false
		}
		var ok bool
		sortKeys = p.tokens
		byCalculation, ok = r.orderBy(p, projection[0].text == "DISTINCT")
		if !ok {
			return false
		}
		sortKeys = sortKeys[:len(sortKeys)-len(p.tokens)]
	}
	limited := p.eat("LIMIT")
	if limited && !p.reportPage(ordered) {
		return false
	}
	if !limited && ordered && (p.peek() == "FETCH" || p.peek() == "OFFSET") {
		if !p.fetchPage() {
			return false
		}
		limited = true
	}
	if len(p.tokens) != 0 {
		return false
	}
	// An ordinary list needs filtering, ordering and a positive row cap.
	// Sorting the displayed calculations supplies one additional link
	// between clauses. Still require either a predicate or a row cap.
	return !simple || filtered && limited || byCalculation && (filtered || limited) ||
		limited && r.orderedDimensions(projection, sortKeys)
}

// A bounded DISTINCT list can prove a complete ordering without a
// predicate. Every key must name the corresponding displayed input, in
// order, without aliases, duplicates, ordinal positions or expressions.
func (r sqlScope) orderedDimensions(columns, sortKeys []token) bool {
	if columns[0].text != "DISTINCT" || r.duplicateOutput || len(r.outputs) != 0 {
		return false
	}
	list := sqlParser{tokens: columns[1:]}
	order := sqlParser{tokens: sortKeys}
	for n := 1; ; n++ {
		c, valid := r.column(&list)
		key, ok := r.column(&order)
		if !valid || !ok || key != c {
			return false
		}
		order.orderDirection()
		if !list.eat(",") {
			return n >= 2 && len(list.tokens) == 0 && len(order.tokens) == 0
		}
		if !order.eat(",") {
			return false
		}
	}
}

func (r sqlScope) filters(p *sqlParser, depth int) bool {
	for {
		if p.eat("(") {
			if depth >= sqlEditorMaxDepth || !r.filters(p, depth+1) || !p.eat(")") {
				return false
			}
		} else {
			col, ok := r.column(p)
			if !ok || !r.filterComparison(p, col.source) {
				return false
			}
			r.labels[col.name] |= sqlInputName
		}
		if !p.eat("AND") {
			return true
		}
	}
}

// Offset pagination needs an explicit ordering and a positive row
// count. The comma spelling reverses the roles of the two integers.
func (p *sqlParser) reportPage(ordered bool) bool {
	count := p.editorPageNumber()
	if count == "" {
		return false
	}
	switch {
	case p.eat(","):
		if !ordered {
			return false
		}
		count = p.editorPageNumber()
	case p.eat("OFFSET"):
		if !ordered || p.editorPageNumber() == "" {
			return false
		}
	}
	return strings.TrimLeft(count, "0") != ""
}

// SQL standard pagination. Require the explicit row count and ONLY,
// excluding an offset alone, expressions, percentages and WITH TIES.
func (p *sqlParser) fetchPage() bool {
	if p.eat("OFFSET") && (p.editorPageNumber() == "" || !p.eat("ROWS") && !p.eat("ROW")) {
		return false
	}
	return p.eat("FETCH") && (p.eat("FIRST") || p.eat("NEXT")) &&
		strings.TrimLeft(p.editorPageNumber(), "0") != "" && (p.eat("ROWS") || p.eat("ROW")) && p.eat("ONLY")
}
