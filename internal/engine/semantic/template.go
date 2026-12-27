package semantic

import (
	"regexp"
	"strings"
)

// A small non-recursive grammar for typed calls and filter pipelines.
// A bare selector, a list of words, or a pipe between two names also
// occurs in ordinary placeholders. Require a literal or explicit context.
const (
	tmplName    = `[a-zA-Z_]\w*`
	tmplPath    = `(?:\.|\$)` + tmplName + `(?:\.` + tmplName + `)*`
	tmplLiteral = `(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[-+]?\d+(?:\.\d+)?)`
	tmplArg     = `(?:` + tmplLiteral + "|" + tmplPath + ")"
	tmplArgs    = `(?:\s+` + tmplArg + ")+"
	tmplPipe    = `\s*\|\s*` + tmplName + "(?:" + tmplArgs + ")?"
)

var typedAction = regexp.MustCompile("^(?:" + tmplName + tmplArgs + "(?:" + tmplPipe + ")*|" + tmplArg + "(?:" + tmplPipe + ")+)$")

func templateAction(text string) bool {
	const maxActionBytes = 1024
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
