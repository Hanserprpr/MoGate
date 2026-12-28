package semantic

// VerifyAggregateReport is an additional condition for a CRS conditional
// match, never a request-level exemption. The report parser must resolve
// each filter to its displayed measure or recognize the single category
// total. Literal content and identifiers cannot supply clause tokens.
func VerifyAggregateReport(value string) bool {
	if len(value) == 0 || len(value) > sqlEditorMaxBytes || sensitiveText(value) {
		return false
	}
	var buf [sqlEditorMaxTokens]token
	tokens := sqlEditorTokens(value, &buf)
	var grouped, filtered bool
	for _, t := range tokens {
		grouped = grouped || t.text == "GROUP"
		filtered = filtered || t.text == "HAVING"
	}
	return grouped && (filtered || hasCategoryMeasure(tokens)) && sqlDocumentQuery(tokens)
}

// The document grammar and the explicit editor share the lexer. A category
// breakdown may only appear in a fully verified, grouped report in either
// mode. Never let the more permissive editor parser accept it on its own.
func hasCategoryMeasure(tokens []token) bool {
	for i := 2; i < len(tokens); i++ {
		if tokens[i].text == "CASE" && tokens[i-1].text == "(" && tokens[i-2].text == "SUM" {
			return true
		}
	}
	return false
}

// Total a bound measure (or count rows) in one category. SUM( was
// consumed by the projection parser. No general predicate, arbitrary
// branch expressions, nested CASE or nonzero fallback is accepted.
func (s sqlDocumentSources) categoryMeasure(p *sqlParser) (e sqlDocumentExpression, ok bool) {
	if !p.eat("CASE") || !p.eat("WHEN") {
		return e, false
	}
	e.inputs[0], ok = s.column(p)
	if !ok || !p.eat("=") {
		return e, false
	}
	if _, valid := p.labelKey(); !valid || !p.eat("THEN") {
		return e, false
	}
	if !p.eat("1") {
		e.inputs[1], ok = s.column(p)
		if !ok || e.inputs[0] == e.inputs[1] {
			return e, false
		}
	}
	e.calculated, e.aggregate, e.function = true, true, "SUM_CASE"
	return e, p.eat("ELSE") && p.eat("0") && p.eat("END") && p.eat(")")
}
