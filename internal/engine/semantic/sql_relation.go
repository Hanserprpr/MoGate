package semantic

// A field may supply a complete table expression without a SELECT around
// it. Treat this as evidence only if the entire relation grammar matches.
type sqlRelation uint8

const (
	sqlUnproven sqlRelation = iota
	sqlDerived
	sqlJoined
)

func (p *sqlParser) relationName() bool {
	if len(p.tokens) == 0 {
		return false
	}
	t := p.tokens[0]
	switch t.text {
	case "CROSS", "NATURAL", "INNER", "LEFT", "RIGHT", "FULL", "OUTER", "JOIN", "ON", "USING":
		return false
	}
	if t.k != word && t.k != ident {
		return false
	}
	p.pop()
	return true
}

func (p *sqlParser) columnNames() bool {
	if !p.eat("(") || !p.relationName() {
		return false
	}
	for p.eat(",") {
		if !p.relationName() {
			return false
		}
	}
	return p.eat(")")
}

func (p *sqlParser) tableAlias() (alias, valid bool) {
	explicit := p.eat("AS")
	if !p.relationName() {
		return false, !explicit
	}
	if p.peek() == "(" && !p.columnNames() {
		return false, false
	}
	return true, true
}

func relationOperand(x sqlNode) bool {
	switch v := x.(type) {
	case *sqlIdent:
		return v.name != "" && v.name != "*"
	case *sqlSubqueryExpr:
		q, ok := v.query.(*sqlSelectStmt)
		return ok && len(q.columns) != 0 && !q.implicitAlias && sqlQueryShape(q)
	}
	return false
}

// Cross and natural joins have no qualification. Other joins require
// ON with a predicate or USING with a list of identifiers. A bare "join"
// in ordinary prose is insufficient.
func (p *sqlParser) joinOperator() (qualified, valid bool) {
	if p.eat("CROSS") {
		return false, p.eat("JOIN")
	}
	natural := p.eat("NATURAL")
	if p.eat("LEFT") || p.eat("RIGHT") || p.eat("FULL") {
		p.eat("OUTER")
	} else {
		p.eat("INNER")
	}
	return !natural, p.eat("JOIN")
}

func (p sqlParser) relationSuffix(left sqlNode) sqlRelation {
	if !relationOperand(left) {
		return sqlUnproven
	}
	explicit := p.peek() == "AS"
	alias, ok := p.tableAlias()
	if !ok {
		return sqlUnproven
	}
	if len(p.tokens) == 0 {
		// Require an explicit alias here. A word following parenthesized
		// text can also be the continuation of a sentence.
		if _, derived := left.(*sqlSubqueryExpr); derived && explicit && alias {
			return sqlDerived
		}
		return sqlUnproven
	}
	for len(p.tokens) != 0 {
		qualified, ok := p.joinOperator()
		if !ok || !relationOperand(p.parsePrimary()) {
			return sqlUnproven
		}
		if _, ok = p.tableAlias(); !ok || p.incomplete {
			return sqlUnproven
		}
		if !qualified {
			continue
		}
		switch {
		case p.eat("ON"):
			if !sqlPredicate(p.parseOrExpr()) || p.incomplete {
				return sqlUnproven
			}
		case p.eat("USING"):
			if !p.columnNames() {
				return sqlUnproven
			}
		default:
			return sqlUnproven
		}
	}
	return sqlJoined
}
