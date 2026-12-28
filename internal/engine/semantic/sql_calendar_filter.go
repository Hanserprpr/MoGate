package semantic

import "time"

// Only the report WHERE grammar can opt into typed dates. Once a DATE
// operand starts, both endpoints of a range must use that exact type.
func (r sqlScope) filterComparison(p *sqlParser, source string) bool {
	if !r.allowCalendarFilter || len(p.tokens) < 2 || p.tokens[1].text != "DATE" {
		return p.editorComparison("WHERE", source)
	}
	switch p.pop() {
	case "=", "<>", "!=", ">", "<", ">=", "<=":
		_, ok := p.calendarLiteral()
		return ok
	case "BETWEEN":
		lo, ok := p.calendarLiteral()
		if !ok || !p.eat("AND") {
			return false
		}
		hi, ok := p.calendarLiteral()
		return ok && !hi.Before(lo)
	}
	return false
}

func (p *sqlParser) calendarLiteral() (time.Time, bool) {
	if !p.eat("DATE") || len(p.tokens) == 0 || p.tokens[0].k != literal {
		return time.Time{}, false
	}
	// Parse the quotes too. The fixed-width layout checks the Gregorian
	// day and month without normalization. Go additionally allows year 0.
	d, err := time.Parse("'"+time.DateOnly+"'", p.pop())
	return d, err == nil && d.Year() != 0
}
