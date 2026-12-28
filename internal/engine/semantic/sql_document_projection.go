package semantic

// Input and output names live in separate SQL scopes. Only a unique
// calculated label that does not shadow an observed input can strengthen
// a list report. Both name sets are bounded by sqlEditorMaxTokens.
type sqlDocumentLabel uint16
type sqlDocumentLabels map[string]sqlDocumentLabel

const (
	sqlInputName sqlDocumentLabel = 1 << iota
	sqlPlainOutput
	sqlAliasedOutput
	sqlCalculatedOutput
	sqlBareGroup
	sqlFirstProjection
	sqlSecondProjection
	sqlAggregateOutput
	sqlRenamedOutput
)

func (s sqlDocumentSources) projected(col sqlDocumentColumn) sqlDocumentLabel {
	if col.source == s.first {
		return sqlFirstProjection
	}
	return sqlSecondProjection
}

// The complete bound shape is comparable. In particular, a repeated
// measure must agree on function, DISTINCT, operands, operator and scale.
type sqlDocumentExpression struct {
	inputs                          [2]sqlDocumentColumn
	function, operand               string
	op, round                       byte
	distinct, calculated, aggregate bool
}

type sqlDocumentOutput struct {
	expr  sqlDocumentExpression
	alias string
}

func sqlColumnExpression(col sqlDocumentColumn) sqlDocumentExpression {
	return sqlDocumentExpression{inputs: [2]sqlDocumentColumn{col}}
}

// Permit one pair of grouping parentheses and one explicit decimal
// rounding step, without a recursive general-purpose expression parser.
func (s sqlDocumentSources) expression(p *sqlParser) (e sqlDocumentExpression, ok bool) {
	wrapped := p.eat("(")
	round := len(p.tokens) > 1 && p.peek() == "ROUND" && p.tokens[1].text == "("
	if round {
		p.pop()
		p.pop()
	}
	e, ok = s.flatExpression(p)
	if !ok {
		return e, false
	}
	if round {
		switch e.function {
		case "", "SUM", "AVG", "MIN", "MAX":
		default:
			return e, false
		}
		if !p.eat(",") || len(p.peek()) != 1 || !digit(p.peek()[0]) {
			return e, false
		}
		e.round = p.pop()[0]
		e.calculated = true
		if !p.eat(")") {
			return e, false
		}
	}
	// A parenthesized name could denote an alias in this dialect.
	// Only allow grouping around a fully resolved expression.
	return e, !wrapped || (e.aggregate || e.calculated) && p.eat(")")
}

func (s sqlDocumentSources) flatExpression(p *sqlParser) (e sqlDocumentExpression, ok bool) {
	if p.eat("CASE") {
		e.calculated, e.function = true, "CASE"
		e.inputs[0], ok = s.labelColumn(p)
		return e, ok
	}
	if len(p.tokens) > 1 && p.tokens[1].text == "(" {
		name := p.pop()
		p.pop()
		if name == "SUM" && p.peek() == "CASE" {
			return s.categoryMeasure(p)
		}
		e.function = name
		switch name {
		case "DATE", "DATE_TRUNC":
			return s.calendarKey(p, name)
		case "COUNT", "SUM", "AVG", "MIN", "MAX":
			e.aggregate = true
			if name == "COUNT" && (p.peek() == "*" || p.peek() == "1") {
				e.operand = p.pop()
				return e, p.eat(")")
			}
			e.distinct = sqlDistinctMeasure(name) && p.eat("DISTINCT")
		case "LOWER", "UPPER", "ABS", "TRIM", "LENGTH":
			e.calculated = true
		default:
			return e, false
		}
		e.inputs[0], ok = s.column(p)
		if ok && !e.distinct && aggregateArithmetic(name, p.peek()) {
			e.op = p.pop()[0]
			e.calculated = true
			e.inputs[1], ok = s.column(p)
			ok = ok && e.inputs[0] != e.inputs[1]
		}
		return e, ok && p.eat(")")
	}
	e.inputs[0], ok = s.column(p)
	op := p.peek()
	if !ok || op != "+" && op != "-" && op != "*" {
		return e, ok
	}
	e.op = p.pop()[0]
	e.calculated = true
	if len(p.tokens) != 0 && p.tokens[0].k == number {
		// An identity operation or multiplication by zero cannot prove
		// a second measure. Compare normalized decimal values.
		e.operand = p.pop()
		return e, !sameOperand(e.operand, "0") && (op != "*" || !sameOperand(e.operand, "1"))
	}
	e.inputs[1], ok = s.column(p)
	return e, ok && e.inputs[0] != e.inputs[1]
}

func (r sqlScope) bind(p *sqlParser, e sqlDocumentExpression) bool {
	var alias string
	if p.eat("AS") {
		alias = p.peek()
		if !p.relationName() || r.labels[alias]&(sqlPlainOutput|sqlAliasedOutput) != 0 {
			return false
		}
		if r.labels[alias]&sqlBareGroup != 0 && (e.calculated || e.aggregate || alias != e.inputs[0].name) {
			return false
		}
		r.labels[alias] |= sqlAliasedOutput
		if e.calculated {
			r.labels[alias] |= sqlCalculatedOutput
		}
		if e.aggregate {
			r.labels[alias] |= sqlAggregateOutput
		} else if alias != e.inputs[0].name {
			r.labels[alias] |= sqlRenamedOutput
		}
	} else if e.calculated {
		return false
	} else if !e.aggregate {
		name := e.inputs[0].name
		if r.labels[name]&sqlAliasedOutput != 0 {
			return false
		}
		if r.labels[name]&sqlPlainOutput != 0 {
			r.duplicateOutput = true
		}
		r.labels[name] |= sqlPlainOutput
	}
	if e.calculated || e.aggregate {
		r.outputs = append(r.outputs, sqlDocumentOutput{e, alias})
	}
	return true
}

// Require a displayed dimension as well as a measure or a distinct
// source column. A join must project inputs from both declared sides.
func (r sqlScope) projection(columns []token) bool {
	p := sqlParser{tokens: columns}
	distinct := p.eat("DISTINCT")
	var first sqlDocumentColumn
	var different, left, right, dimension, aggregate bool
	var calendar, ranked bool
	for {
		var e sqlDocumentExpression
		var ok bool
		if len(p.tokens) > 1 && p.tokens[1].text == "(" && sqlRankingFunction(p.peek()) {
			if ranked || distinct || r.group != nil || r.second != "" {
				return false
			}
			ranked = true
			e, ok = r.rankWindow(&p)
		} else {
			e, ok = r.expression(&p)
		}
		if !ok || e.aggregate && r.group == nil || !r.bind(&p, e) {
			return false
		}
		aggregate = aggregate || e.aggregate
		dimension = dimension || !e.aggregate && (!e.calculated || r.group != nil)
		_, exact := r.group[e]
		if e.isCalendarKey() {
			if calendar || distinct || !exact || r.grouped(e.inputs[0]) {
				return false
			}
			calendar = true
		}
		if exact {
			r.group[e] = true
		}
		for _, col := range e.inputs {
			if col.name == "" {
				continue
			}
			if r.group != nil && !e.aggregate && !exact && !r.grouped(col) {
				return false
			}
			r.labels[col.name] |= sqlInputName
			if !e.calculated && !e.aggregate {
				r.labels[col.name] |= r.projected(col)
			}
			left = left || col.source == r.first
			right = right || col.source == r.second
			if first.name == "" {
				first = col
			} else if first != col {
				different = true
			}
		}
		if !p.eat(",") {
			break
		}
	}
	// Show each transformed key, plus every dimension in a calendar report.
	for key, displayed := range r.group {
		if (calendar || key.calculated) && !displayed {
			return false
		}
	}
	if (calendar || ranked) && !r.analyticOutputs(ranked) {
		return false
	}
	return len(p.tokens) == 0 && dimension && left && (r.second == "" || right) &&
		(r.group == nil && different || r.group != nil && aggregate)
}
