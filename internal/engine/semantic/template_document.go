package semantic

import (
	"strings"
	"unicode"
)

// safeTemplateDocument recognizes a complete display document, not a
// standalone action or an arbitrary string a server could safely evaluate.
// The caller must independently establish the field context. Syntax alone
// cannot establish what an application's data slots and helpers are bound to.
func safeTemplateDocument(value string) bool {
	// Keep the same bounds as safeTemplateEditorValue. Parse the narrower
	// data-only grammar directly instead of scanning each action twice.
	if len(value) > 4096 || !strings.Contains(value, "{{") || !strings.Contains(value, "}}") {
		return false
	}
	var prose, formatted bool
	for actions := 0; ; actions++ {
		text, rest, open := strings.Cut(value, "{{")
		// Literal text excludes markup, braces, sigils, underscores and
		// parentheses. The remaining bare legacy marker is a qualified
		// name with three dots. Keep the full regexp for such fragments.
		if !templatePlainText(text) || strings.Count(text, ".") >= 3 && templateExpr.MatchString(text) {
			return false
		}
		previousLetter := false
		for _, r := range text {
			letter := unicode.IsLetter(r)
			if r >= 0xff01 && r <= 0xff5e && (letter || unicode.IsDigit(r)) {
				return false
			}
			prose = prose || previousLetter && letter
			previousLetter = letter
		}
		if !open {
			return prose && formatted
		}
		body, tail, closed := strings.Cut(rest, "}}")
		if !closed || actions >= 16 || len(body) > maxActionBytes {
			return false
		}
		usesHelper, ok := documentDisplayAction(body)
		if !ok {
			return false
		}
		formatted = formatted || usesHelper
		value = tail
	}
}

// Exactly one flat, dot-prefixed selector is required. displayOperand
// already rejects restricted objects, sensitive fields and double underscores.
// The only other words are fixed formatters; no calls, operators or literals
// beyond a bounded width can enter the action.
func documentDisplayAction(body string) (formatted, valid bool) {
	return parseDisplayAction(body, documentDisplayHelper)
}

// The paragraph grammar may recognize more formatters. Both grammars
// share the same slot, separator, arity and pipeline limits.
func parseDisplayAction(body string, helper func(string) bool) (formatted, valid bool) {
	body = strings.TrimSuffix(strings.TrimPrefix(body, "- "), " -")
	head, rest, more := strings.Cut(body, "|")
	head = strings.Trim(head, " \t")
	space := strings.LastIndexByte(head, ' ')
	if space >= 0 && !helper(strings.TrimRight(head[:space], " ")) {
		return false, false
	}
	slot := head[space+1:]
	if len(slot) < 2 || slot[0] != '.' || strings.Contains(slot[1:], ".") || !displayOperand(slot) {
		return false, false
	}
	formatted = space >= 0 || more
	for n := 0; more; n++ {
		part, tail, next := strings.Cut(rest, "|")
		if n >= 4 || !helper(strings.Trim(part, " \t")) {
			return false, false
		}
		rest, more = tail, next
	}
	return formatted, true
}

func documentDisplayHelper(part string) bool {
	name, args, _ := strings.Cut(part, " ")
	args = strings.TrimLeft(args, " ")
	// Widths use canonical decimals. The shared helper checks arity,
	// formatter names and the numeric bound for prefix and pipe forms.
	return (args == "" || args[0] >= '1' && args[0] <= '9') && displayHelper(name, args, false)
}
