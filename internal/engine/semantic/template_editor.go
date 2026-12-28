package semantic

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// Positive evidence only for a declared display-template field. This is a
// small syntax subset, not authorization to evaluate arbitrary object methods.
// The application still has to bind plain data and trusted formatting helpers.
func safeTemplateEditorValue(v string) bool {
	const maxBytes, maxActions = 4096, 16
	if len(v) > maxBytes || !strings.Contains(v, "{{") || !strings.Contains(v, "}}") {
		return false
	}
	original := v
	for i := 0; i < maxActions; i++ {
		prefix, rest, ok := strings.Cut(v, "{{")
		if !ok || !templatePlainText(prefix) {
			return false
		}
		body, tail, closed := strings.Cut(rest, "}}")
		if !closed || len(body) > maxActionBytes || !displayAction(body) {
			return false
		}
		if !strings.Contains(tail, "{{") {
			return templatePlainText(tail) && !templateExpr.MatchString(original)
		}
		v = tail
	}
	return false
}

// Keep surrounding prose and quoted strings unambiguous. Reject encoding
// markers, markup, control/format characters, and unmatched delimiters.
func templatePlainText(s string) bool {
	for _, r := range s {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(" \t\r\n.,:!?'-—–’。，：！？、", r) {
			return false
		}
	}
	return true
}

func displayAction(body string) bool {
	if strings.ContainsAny(body, "\r\n") {
		return false
	}
	body = strings.TrimSuffix(strings.TrimPrefix(body, "- "), " -")
	head, rest, pipeline := strings.Cut(body, "|")
	head = strings.Trim(head, " \t")
	if !displayOperand(head) {
		// Prefix calls take exactly one value, optionally following a
		// bounded width. Arbitrary call sites and nested helpers stay out.
		name, args, ok := strings.Cut(head, " ")
		if !ok || !displayHelper(name, strings.TrimLeft(args, " "), true) {
			return false
		}
	}
	for n := 0; pipeline; n++ {
		part, tail, more := strings.Cut(rest, "|")
		name, args, _ := strings.Cut(strings.Trim(part, " \t"), " ")
		if n >= 4 || !displayHelper(name, strings.TrimLeft(args, " "), false) {
			return false
		}
		rest, pipeline = tail, more
	}
	return true
}

func displayHelper(name, args string, prefix bool) bool {
	switch name {
	case "lower", "upper", "title", "trim", "capitalize", "currency":
	case "indent", "truncate":
		width, value, _ := strings.Cut(args, " ")
		n, err := strconv.ParseUint(width, 10, 8)
		if err != nil || n == 0 || n > 128 || len(width) > 3 {
			return false
		}
		args = strings.TrimLeft(value, " ")
	default:
		return false
	}
	if prefix {
		return displayOperand(args)
	}
	return args == ""
}

var restrictedSelector = regexp.MustCompile(`(?i)^(?:` + templateObject +
	`|context|this|root|globals?|env|environ|environment|server|runtime|process|os|system|debug|settings|admin` +
	`|class|classloader|getclass|getruntime|prototype|constructor|methods?|builtins|attr|lookup` +
	`|if|else|end|define|block|with|for|set|import|include|template|execute|exec|eval|call|file|open|read|write|raw|safe)$`)

func displayOperand(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	if s[0] == '"' || s[0] == '\'' {
		return len(s) >= 2 && s[len(s)-1] == s[0] && strings.IndexByte(s[1:len(s)-1], s[0]) < 0 && templatePlainText(s[1:len(s)-1])
	}
	if digit(s[0]) {
		_, err := strconv.ParseUint(s, 10, 64)
		return err == nil
	}
	s = strings.TrimPrefix(s, ".")
	if strings.Count(s, ".") >= 4 || strings.Contains(s, "__") || sensitiveText(s) {
		return false
	}
	for part := range strings.SplitSeq(s, ".") {
		if len(part) == 0 || len(part) > 64 || !alpha(part[0]) || restrictedSelector.MatchString(part) {
			return false
		}
		for i := 1; i < len(part); i++ {
			if !nameByte(part[i]) {
				return false
			}
		}
	}
	return true
}
