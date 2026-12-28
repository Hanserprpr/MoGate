package semantic

import (
	"regexp"
	"strings"
)

// Allow a continuous phrase in scripts that often omit word separators.
// A single alphabetic label plus a slot is insufficient evidence.
var unspacedPhrase = regexp.MustCompile(`[\p{Han}\p{Hiragana}\p{Katakana}\p{Hangul}\p{Thai}]{4}`)

// optionalDisplay recognizes one guard on the exact lower-initial slot
// displayed once in its body. It provides semantic document evidence only.
func optionalDisplay(value string) bool {
	if len(value) > 4096 || !strings.Contains(value, "{{") || !strings.Contains(value, "end") || strings.Contains(value, "--") {
		return false
	}
	// Keep quotations and word counts local to each fragment. Only the
	// displayed slot can interrupt a sentence or a balanced quotation.
	var accents bool
	prose := func(left, right string, sentence bool) bool {
		var p displayParagraph
		if !p.literal(left) || !p.literal(right) || p.closer != 0 || p.looseQuote {
			return false
		}
		accents = accents || p.accents
		return !sentence || paragraphEnding(strings.TrimRight(right, paragraphSpace), false) &&
			(p.words >= 2 || p.substantial && (unspacedPhrase.MatchString(left) || unspacedPhrase.MatchString(right)))
	}

	prefix, guard, rest := optionalAction(value)
	if len(guard) < 4 || guard[:2] != "if" || guard[2] != ' ' && guard[2] != '\t' {
		return false
	}
	slot := strings.TrimLeft(guard[3:], " \t")
	if !displayKeys(slot) || !prose("", prefix, false) {
		return false
	}
	left, output, rest := optionalAction(rest)
	right, control, rest := optionalAction(rest)
	if output != slot || !prose(left, right, true) {
		return false
	}
	if control == "else" {
		var fallback string
		fallback, control, rest = optionalAction(rest)
		if !prose("", fallback, true) {
			return false
		}
	}
	if control != "end" || !prose("", rest, false) || sensitiveText(value) || templateExpr.MatchString(value) {
		return false
	}
	if accents {
		plain := strings.Map(stripDisplayAccent, value)
		return !sensitiveText(plain) && !templateExpr.MatchString(plain)
	}
	return true
}

// An empty action fails every required position in the grammar.
func optionalAction(s string) (text, action, rest string) {
	text, tail, open := strings.Cut(s, "{{")
	action, rest, closed := strings.Cut(tail, "}}")
	if !open || !closed || len(action) > maxActionBytes {
		return "", "", ""
	}
	return text, strings.Trim(action, " \t"), rest
}
