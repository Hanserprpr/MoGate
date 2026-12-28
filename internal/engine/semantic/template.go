package semantic

import (
	"regexp"
	"strings"
)

// A small non-recursive grammar for typed calls and filter pipelines.
// A bare selector, a list of words, or a pipe between two names also
// occurs in ordinary placeholders. Require a literal or explicit context.
const (
	tmplName       = `[a-zA-Z_]\w*`
	tmplPath       = `(?:\.|\$)` + tmplName + `(?:\.` + tmplName + `)*`
	tmplLiteral    = `(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[-+]?\d+(?:\.\d+)?)`
	tmplArg        = `(?:` + tmplLiteral + "|" + tmplPath + ")"
	tmplArgs       = `(?:\s+` + tmplArg + ")+"
	tmplPipe       = `\s*\|\s*` + tmplName + "(?:" + tmplArgs + ")?"
	maxActionBytes = 1024
)

var typedAction = regexp.MustCompile("^(?:" + tmplName + tmplArgs + "(?:" + tmplPipe + ")*|" + tmplArg + "(?:" + tmplPipe + ")+)$")

func templateAction(text string) bool {
	if !strings.Contains(text, "}}") {
		return false
	}
	for {
		_, rest, ok := strings.Cut(text, "{{")
		if !ok {
			return false
		}
		// Advance past each delimiter once, even on long runs of braces.
		end := strings.IndexAny(rest, "{}")
		if end < 0 {
			return false
		}
		text = rest[end:]
		if end > maxActionBytes || !strings.HasPrefix(text, "}}") {
			continue
		}
		body := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(rest[:end], "- "), " -"))
		if typedAction.MatchString(body) {
			return true
		}
		text = text[2:]
	}
}

// Two qualified names in templateExpr appear without braces, sigils,
// calls or double underscores. Their middle components are mandatory,
// whereas dots alone are common in column names and display fields.
func templateQualifiedName(text string) bool {
	for {
		_, tail, found := strings.Cut(text, ".")
		if !found {
			return false
		}
		if foldPrefix(tail, "env.") || foldPrefix(tail, "template.") {
			return true
		}
		text = tail
	}
}

// Try the bounded action grammar before inspecting legacy syntax.
func hasTemplateSyntax(text string) bool {
	if templateAction(text) {
		return true
	}
	return (strings.Contains(text, "<%") || strings.ContainsAny(text, "#$") || strings.Contains(text, "__") ||
		strings.Contains(text, "?") && strings.Contains(text, "(") ||
		strings.Contains(text, "{") && strings.ContainsAny(text, "(}") || templateQualifiedName(text)) &&
		templateExpr.MatchString(text)
}
