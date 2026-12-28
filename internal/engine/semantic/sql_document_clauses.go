package semantic

import "strings"

type sqlDocumentGroup map[sqlDocumentExpression]bool

// GROUP BY has no access to output aliases. An exact transformed key can
// group that calculation, but never the underlying untransformed column.
func (r sqlScope) groupBy(p *sqlParser) bool {
	for {
		original := p.tokens
		e, ok := r.expression(p)
		if !ok || e.aggregate || e.op != 0 {
			return false
		}
		if e.isCalendarKey() {
			if _, duplicate := r.group[e]; duplicate {
				return false
			}
		}
		col := e.inputs[0]
		r.labels[col.name] |= sqlInputName
		if !e.calculated && len(original)-len(p.tokens) == 1 {
			r.labels[col.name] |= sqlBareGroup
		}
		r.group[e] = false
		if !p.eat(",") {
			return true
		}
	}
}

func (r sqlScope) grouped(col sqlDocumentColumn) bool {
	_, ok := r.group[sqlColumnExpression(col)]
	return ok
}

func (r sqlScope) alias(p *sqlParser) bool {
	return r.labels[p.peek()]&sqlAliasedOutput != 0 &&
		(len(p.tokens) < 2 || p.tokens[1].text != "." && p.tokens[1].text != "(")
}

// Compare parsed expressions, not their spelling. A qualifier resolves
// against the input sources even when its suffix is also an output name.
func (r *sqlReport) displayed(e sqlDocumentExpression) bool {
	for _, output := range r.outputs {
		if e == output.expr {
			return true
		}
	}
	return false
}

func (r sqlScope) measure(p *sqlParser) (sqlDocumentExpression, bool) {
	if r.alias(p) {
		name := p.pop()
		if r.labels[name]&sqlInputName == 0 {
			for _, output := range r.outputs {
				if name == output.alias {
					return output.expr, output.expr.aggregate
				}
			}
		}
		return sqlDocumentExpression{}, false
	}
	e, ok := r.expression(p)
	return e, ok && e.aggregate && r.displayed(e)
}

// Only comparisons of displayed aggregates against decimal thresholds.
// A COUNT of all rows in a group is at least one. A nullable input may
// produce zero. In neither case admit a predicate decided by that bound.
func (r sqlScope) having(p *sqlParser) bool {
	prior := make(map[sqlDocumentExpression]bool)
	for {
		e, ok := r.measure(p)
		if !ok || e.function == "SUM_CASE" {
			return false
		}
		op := p.pop()
		switch op {
		case "=", "!=", "<>", "<", ">", "<=", ">=":
		default:
			return false
		}
		negative := p.eat("-")
		if len(p.tokens) == 0 || p.tokens[0].k != number {
			return false
		}
		n := p.pop()
		if e.function == "COUNT" {
			if negative || strings.Contains(n, ".") {
				return false
			}
			allRows := e.operand != ""
			if allRows && sameOperand(n, "0") {
				return false
			}
			// A distinct count of a grouping column is either 0
			// (the NULL group) or 1. Exclude fixed outcomes at either end.
			if e.distinct && r.grouped(e.inputs[0]) && !sameOperand(n, "0") &&
				(!sameOperand(n, "1") || op == ">" || op == "<=") {
				return false
			}
			if allRows {
				e.operand = "*" // COUNT(1) and COUNT(*) count the same rows.
			}
			minimum := !allRows && sameOperand(n, "0") || allRows && sameOperand(n, "1")
			if minimum && (op == ">=" || op == "<") {
				return false
			}
		}
		// A second predicate on the same measure needs range analysis,
		// even when one reference uses its alias. Decline that proof.
		if prior[e] {
			return false
		}
		if !p.eat("AND") {
			return true
		}
		prior[e] = true
	}
}

func (r sqlScope) orderBy(p *sqlParser, distinct bool) (byCalculation, ok bool) {
	if len(r.outputs) == 1 && sqlRankingFunction(r.outputs[0].expr.function) {
		ok = r.rankOrder(p, r.outputs[0])
		return ok, ok
	}
	displayed := true
	for {
		if r.alias(p) {
			label := r.labels[p.pop()]
			if label&(sqlCalculatedOutput|sqlAggregateOutput|sqlRenamedOutput) != 0 && label&sqlInputName != 0 {
				return false, false
			}
			byCalculation = byCalculation || label&sqlCalculatedOutput != 0
		} else {
			e, ok := r.expression(p)
			if !ok {
				return false, false
			}
			if e.calculated || e.aggregate {
				if !r.displayed(e) {
					return false, false
				}
				byCalculation = true
			} else {
				col := e.inputs[0]
				if r.group != nil && !r.grouped(col) || distinct && r.labels[col.name]&r.projected(col) == 0 {
					return false, false
				}
				displayed = displayed && r.labels[col.name]&sqlPlainOutput != 0
			}
		}
		p.orderDirection()
		if !p.eat(",") {
			return byCalculation && displayed, true
		}
	}
}
