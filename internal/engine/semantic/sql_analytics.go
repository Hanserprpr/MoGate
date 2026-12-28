package semantic

import "strings"

func (e sqlDocumentExpression) isCalendarKey() bool {
	return e.function == "DATE" || e.function == "DATE_TRUNC"
}

// The date function and its opening parenthesis have been consumed.
// Keep the unit in the expression key: only the same input and granularity
// can resolve the projection, grouping and any repeated sort expression.
func (s sqlDocumentSources) calendarKey(p *sqlParser, name string) (e sqlDocumentExpression, ok bool) {
	e.function, e.calculated = name, true
	if name == "DATE_TRUNC" {
		e.operand = strings.ToUpper(p.pop())
		switch e.operand {
		case "'HOUR'", "'DAY'", "'WEEK'", "'MONTH'", "'QUARTER'", "'YEAR'":
		default:
			return e, false
		}
		if !p.eat(",") {
			return e, false
		}
	}
	e.inputs[0], ok = s.column(p)
	return e, ok && p.eat(")")
}

func sqlRankingFunction(name string) bool {
	switch name {
	case "ROW_NUMBER", "RANK", "DENSE_RANK":
		return true
	}
	return false
}

func (p *sqlParser) orderDirection() string {
	if p.eat("DESC") {
		return "DESC"
	}
	p.eat("ASC")
	return "ASC"
}

// Only the projection may introduce a window. Both arguments belong to
// the input scope, never to an earlier output alias or a named window.
func (s sqlDocumentSources) rankWindow(p *sqlParser) (e sqlDocumentExpression, ok bool) {
	e.function, e.calculated = p.pop(), true
	if !p.eat("(") || !p.eat(")") || !p.eat("OVER") || !p.eat("(") || !p.eat("PARTITION") || !p.eat("BY") {
		return e, false
	}
	e.inputs[0], ok = s.column(p)
	if !ok || !p.eat("ORDER") || !p.eat("BY") {
		return e, false
	}
	e.inputs[1], ok = s.column(p)
	if !ok || e.inputs[0] == e.inputs[1] {
		return e, false
	}
	e.operand = p.orderDirection()
	return e, p.eat(")")
}

// Wait until every input and output is known before checking for shadowing.
// A calendar breakdown displays only dimensions and ordinary aggregates.
// A ranking list has exactly one calculation and shows both window keys.
func (r sqlScope) analyticOutputs(ranked bool) bool {
	if r.duplicateOutput {
		return false
	}
	for name, flags := range r.labels {
		if flags&sqlAliasedOutput != 0 && (flags&sqlInputName != 0 || name == r.first || name == r.second) {
			return false
		}
	}
	if ranked {
		if len(r.outputs) != 1 {
			return false
		}
		for _, col := range r.outputs[0].expr.inputs {
			if r.labels[col.name]&sqlPlainOutput == 0 {
				return false
			}
		}
		return true
	}
	for _, out := range r.outputs {
		if !out.expr.isCalendarKey() && (!out.expr.aggregate || out.expr.function == "SUM_CASE") {
			return false
		}
	}
	return true
}

// A ranked report must actually use the rank. An optional preceding
// sort key must resolve to the same displayed partition, not a namesake.
func (r sqlScope) rankOrder(p *sqlParser, out sqlDocumentOutput) bool {
	if p.peek() != out.alias {
		col, ok := r.column(p)
		if !ok || col != out.expr.inputs[0] {
			return false
		}
		p.orderDirection()
		if !p.eat(",") {
			return false
		}
	}
	if !p.eat(out.alias) {
		return false
	}
	p.orderDirection()
	return true
}
