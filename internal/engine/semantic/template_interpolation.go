package semantic

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

type paragraphForm uint8

const (
	compositionForm paragraphForm = 1 << iota
	interpolationForm
	// An additional constraint on both grammars, never a third alternative.
	requireNumber
)

// presentationDocument requires lower-initial map keys throughout. A
// bare name can be a niladic function and an exported selector can be a
// method. Never evaluate either to make this decision.
func presentationDocument(value string) bool {
	return parseDisplayParagraph(value, interpolationForm)
}

// composedDisplay accepts the union of two complete grammars. Once a
// feature rules out a grammar it cannot be restored by a later action.
func composedDisplay(value string) bool {
	return parseDisplayParagraph(value, compositionForm|interpolationForm)
}

const paragraphSpace = " \t\r\n\u3000\u00a0\u202f"

func parseDisplayParagraph(value string, forms paragraphForm) bool {
	if len(value) > 4096 || !strings.Contains(value, "{{") || !strings.Contains(value, "}}") {
		return false
	}
	numeric := forms&requireNumber != 0
	forms &^= requireNumber
	var p displayParagraph
	var first string
	var formatted, distinct, exported, labelled, quotedLabel, separated bool
	rest := value
	for n := 0; ; n++ {
		text, next, open := strings.Cut(rest, "{{")
		// A frame must tightly enclose one action. Quotes inside a
		// numeric format belong exclusively to the action grammar.
		frame := ""
		switch {
		case open && strings.HasSuffix(text, "**"):
			frame = "**"
			forms &= compositionForm
			p.mapOnly = true
		case open && strings.HasSuffix(text, "\""):
			frame = "\""
			forms &= interpolationForm
		}
		text = text[:len(text)-len(frame)]
		before := p.words
		if forms == 0 || !p.literal(text) || frame == "\"" && p.closer != 0 {
			return false
		}
		end := strings.TrimRight(text, paragraphSpace)
		if !open {
			if !formatted || p.closer != 0 || p.words == 0 || p.mapOnly && exported {
				return false
			}
			ended := paragraphEnding(end, exported)
			// Short labels can introduce a complete composition. An
			// unlabelled one-word sentence needs stronger prose evidence.
			labelled = labelled || quotedLabel && !exported
			composed := forms&compositionForm != 0 && (distinct || ended) &&
				(p.words >= 2 || labelled || distinct && ended)
			presented := forms&interpolationForm != 0 && !p.looseQuote &&
				(ended || distinct && separated) && (distinct || p.words >= 2 || p.substantial)
			if !composed && !presented {
				return false
			}
			if p.accents {
				plain := strings.Map(stripDisplayAccent, value)
				if sensitiveText(plain) || templateExpr.MatchString(plain) {
					return false
				}
			}
			return !sensitiveText(value) && !templateExpr.MatchString(value)
		}
		if n >= 16 || n > 0 && text == "" {
			return false
		}
		if forms&compositionForm != 0 && p.words > 0 {
			const separators = ":,：，—–،"
			last, size := utf8.DecodeLastRuneInString(end)
			labelled = labelled || strings.ContainsRune(separators, last)
			if strings.ContainsRune("“《「『«‹", last) {
				prev, _ := utf8.DecodeLastRuneInString(strings.TrimRight(end[:len(end)-size], paragraphSpace))
				quotedLabel = quotedLabel || strings.ContainsRune(separators, prev)
			}
		}
		body, tail, closed := strings.Cut(next, "}}")
		if !closed || len(body) > maxActionBytes {
			return false
		}
		var paired bool
		if rest, paired = strings.CutPrefix(tail, frame); !paired {
			return false
		}
		slot, helper := p.action(body)
		if slot == "" {
			return false
		}
		exported = exported || slot[1] < 'a'
		if p.mapOnly && exported {
			return false
		}
		// The transaction review prechecked exactly two double quotes.
		// Only one formatted action may use them, and action already
		// validated its fixed decimal conversion and entire selector.
		if numeric {
			if !interpolationSlot(slot) || helper && (formatted || !strings.HasPrefix(strings.TrimLeft(body, " \t"), "printf")) ||
				!helper && strings.Trim(body, " \t") != slot {
				return false
			}
		} else if forms&interpolationForm != 0 && (exported || !interpolationSlot(slot)) {
			forms &^= interpolationForm
		}
		if first == "" {
			first = slot
		} else {
			distinct = distinct || !strings.EqualFold(first, slot)
			separated = separated || p.words > before || strings.Contains(text, "\n")
		}
		formatted = formatted || helper
	}
}

// A balanced quotation may follow the punctuation only for map keys.
func paragraphEnding(end string, exported bool) bool {
	last, size := utf8.DecodeLastRuneInString(end)
	if !exported && strings.ContainsRune("”》」』»›", last) {
		last, _ = utf8.DecodeLastRuneInString(strings.TrimRight(end[:len(end)-size], paragraphSpace))
	}
	return strings.ContainsRune(".!?。！？؟।", last)
}

// The action grammar checked the syntax of each key. Exclude constants,
// control words and built-ins even when in the position of a field.
var interpolationKeyword = regexp.MustCompile(`(?i)^(?:true|false|nil|null|none|and|or|not|break|continue|while|return|case|when|unless|` +
	`assign|capture|render|macro|index|slice|len|print|printf|println|dump)$`)

func interpolationSlot(slot string) bool {
	for key := range strings.SplitSeq(slot[1:], ".") {
		if key[0] < 'a' || interpolationKeyword.MatchString(key) {
			return false
		}
	}
	return true
}
