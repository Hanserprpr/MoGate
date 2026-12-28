package semantic

import "strings"

const (
	sqlLabelMaxBranches = 4
	sqlLabelMaxBytes    = 32
)

// A label maps a single bound column to a small set of distinct captions.
// No expression parsing or recovery inside the branches. The projection's
// normal calculated-column checks require AS and bind the resulting alias.
func (s sqlDocumentSources) labelColumn(p *sqlParser) (sqlDocumentColumn, bool) {
	col, ok := s.column(p)
	if !ok {
		return col, false
	}
	var keys [sqlLabelMaxBranches]sqlLabelKey
	var captions [sqlLabelMaxBranches]string
	n := 0
	for p.eat("WHEN") {
		if n == len(keys) {
			return col, false
		}
		key, ok := p.labelKey()
		if !ok || n > 0 && key.value.k != keys[0].value.k || !p.eat("THEN") {
			return col, false
		}
		for _, prior := range keys[:n] {
			if key.equal(prior) {
				return col, false
			}
		}
		caption, ok := p.labelCaption(captions[:n])
		if !ok {
			return col, false
		}
		keys[n], captions[n] = key, caption
		n++
	}
	if n == 0 || !p.eat("ELSE") {
		return col, false
	}
	_, ok = p.labelCaption(captions[:n])
	return col, ok && p.eat("END")
}

type sqlLabelKey struct {
	value    token
	negative bool
}

func (p *sqlParser) labelKey() (key sqlLabelKey, ok bool) {
	minus := p.eat("-")
	if len(p.tokens) == 0 || minus && p.tokens[0].k != number {
		return key, false
	}
	key.value = p.tokens[0]
	p.pop()
	switch key.value.k {
	case number:
		key.negative = minus && !sameOperand(key.value.text, "0")
		return key, true
	case literal:
		return key, sqlLabelText(key.value.text, false)
	case keyword:
		return key, key.value.text == "TRUE" || key.value.text == "FALSE"
	}
	return key, false
}

func (k sqlLabelKey) equal(other sqlLabelKey) bool {
	if k.value.k == number {
		return k.negative == other.negative && sameOperand(k.value.text, other.value.text)
	}
	return strings.EqualFold(k.value.text, other.value.text)
}

func (p *sqlParser) labelCaption(prior []string) (string, bool) {
	if len(p.tokens) == 0 || p.tokens[0].k != literal {
		return "", false
	}
	text := p.pop()
	for _, caption := range prior {
		if strings.EqualFold(text, caption) {
			return "", false
		}
	}
	return text, sqlLabelText(text, true)
}

// The editor lexer already requires single quotes and ASCII. A code may be
// numeric text, but a caption must contain a letter.
func sqlLabelText(quoted string, caption bool) bool {
	if len(quoted) < 3 || len(quoted) > sqlLabelMaxBytes+2 {
		return false
	}
	text := quoted[1 : len(quoted)-1]
	if text[0] == ' ' || text[len(text)-1] == ' ' {
		return false
	}
	letter := false
	for i := range len(text) {
		c := text[i]
		if !nameByte(c) && c != ' ' && c != '-' {
			return false
		}
		letter = letter || alpha(c)
	}
	return !caption || letter
}
