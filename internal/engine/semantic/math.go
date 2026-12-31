package semantic

import (
	"bytes"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"

	"mogate/internal/model"
)

// VerifyCorazaMath binds the original JSON to all Coraza arguments before
// rescanning the entire request, including headers and alternate views.
func (a *Adapter) VerifyCorazaMath(site model.Site, r *http.Request, args map[string]string, key string) bool {
	if !a.documentChecksEnabled(site) || site.MergedPlain || len(site.SemanticEditors) != 0 || key == "" || len(args) > 128 {
		return false
	}
	return reviewMath(r, args, key, args[key])
}

// A standalone finding has no Coraza argument map. Require exactly one
// original string equal to its evidence in the duplicate-checked JSON tree.
func reviewMath(r *http.Request, args map[string]string, key, source string) bool {
	if len(source) > 8192 || !strings.Contains(source, "$(") || !documentEnvelopeWithEscape(r, `\\`) || !route.MatchString(r.URL.Path) {
		return false
	}
	media, _, err := bodyMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return false
	}
	body, err := capture(r)
	if err != nil || int64(len(body)) != r.ContentLength || !utf8.Valid(body) {
		return false
	}
	bound := false
	review := jsonNameReview{checkString: func(path, value string) bool {
		if value != source {
			return len(value) <= 1024 && mathParagraph(value, false)
		}
		if bound || args != nil && path != key || !mathParagraph(value, true) {
			return false
		}
		bound = true
		return true
	}}
	if !review.document(bytes.NewReader(body), args, 0) || !bound {
		return false
	}
	s := scan{cfg: model.DefaultSemanticConfig(), mathText: source, mathFolded: foldWide(source)}
	s.cfg.Threshold = 1
	s.protocol(r)
	status := s.inspectFields(r, args == nil, true, nil)
	return status.complete && !status.tooManyArgs && s.signals == 0
}

var (
	mathProse = regexp.MustCompile(`^[\pL\pN \t\r\n.,:!?_()*+，。！？：；、（）【】“”《》—–-]*$`)
	mathStart = regexp.MustCompile(`^ *(?:[a-zA-Z0-9+-]|\\[a-zA-Z])`)
	mathAside = regexp.MustCompile(`^[a-zA-Z0-9_ +*/=(),.{}^\\-]+$`)
)

// Pair every delimiter, including display math. A valid first formula
// cannot justify a second unexplained substitution or a shell operator.
func mathParagraph(text string, require bool) bool {
	if suspicious(text) || unescapeUnits(text) != text || utf7Syntax(text) != text ||
		!utf8.ValidString(text) || strings.ContainsRune(text, utf8.RuneError) {
		return false
	}
	found := false
	for {
		before, rest, ok := strings.Cut(text, "$")
		if !mathProse.MatchString(before) {
			return false
		}
		if !ok {
			return found == require
		}
		display := strings.HasPrefix(rest, "$")
		if display {
			rest = rest[1:]
		}
		formula, tail, closed := strings.Cut(rest, "$")
		if !closed || len(formula) == 0 || len(formula) > 512 {
			return false
		}
		if display {
			tail, ok = strings.CutPrefix(tail, "$")
			if !ok {
				return false
			}
		}
		if strings.HasPrefix(tail, "(") || strings.HasPrefix(tail, "$") {
			return false
		}
		if formula[0] == '(' {
			if !require || !mathExpression(formula) {
				return false
			}
			found = true
		} else if !mathAside.MatchString(formula) || !mathStart.MatchString(formula) {
			return false
		}
		text = tail
	}
}

// Recognize arithmetic, signed terms, indexed variables and implicit
// products. Restrict the command-shaped leading group to single-letter
// variables, never a free-form name, argument list or filesystem path.
func mathExpression(expr string) bool {
	var stack [16]byte
	depth := 0
	operand, signal, leading := false, false, true
	if len(expr) == 0 || expr[0] != '(' {
		return false
	}
	for i := 0; i < len(expr); {
		c := expr[i]
		i++
		switch {
		case c == ' ':
			if operand && i < len(expr) && (alpha(expr[i]) || digit(expr[i])) {
				return false
			}
		case c == '(' || c == '{':
			if depth == len(stack) || c == '{' && (i < 2 || expr[i-2] != '_' && expr[i-2] != '^') {
				return false
			}
			stack[depth] = c
			depth++
			operand = false
		case c == ')' || c == '}':
			if !operand || depth == 0 || c == ')' && stack[depth-1] != '(' || c == '}' && stack[depth-1] != '{' {
				return false
			}
			depth--
			if depth == 0 {
				leading = false
			}
		case alpha(c):
			// Allow short implicit products outside the opening group.
			if i < len(expr) && alpha(expr[i]) && (leading || i+1 < len(expr) && alpha(expr[i+1])) {
				return false
			}
			operand = true
		case digit(c):
			for i < len(expr) && digit(expr[i]) {
				i++
			}
			if i+1 < len(expr) && expr[i] == '.' && digit(expr[i+1]) {
				i++
				for i < len(expr) && digit(expr[i]) {
					i++
				}
			}
			operand = true
		case c == '\\':
			start := i
			for i < len(expr) && alpha(expr[i]) {
				i++
			}
			switch expr[start:i] {
			case "cdot", "times", "div", "pm", "mp", "neq", "le", "ge", "leq", "geq":
				if !operand {
					return false
				}
				signal = true
				operand = false
			case "alpha", "beta", "gamma", "theta", "lambda", "mu", "pi", "sigma", "omega":
				operand = true
			default:
				return false
			}
		case c == '+' || c == '-':
			if leading && operand && expr[i-2] == ' ' && i < len(expr) && alpha(expr[i]) {
				return false
			}
			if operand {
				signal = true
			} else if i > 1 && expr[i-2] != '(' && expr[i-2] != '{' {
				return false
			}
			operand = false
		case c == '/' && leading:
			// An unspaced relative path can also be a command name.
			if !operand || i >= len(expr) || !digit(expr[i]) && !(expr[i-2] == ' ' && expr[i] == ' ') {
				return false
			}
			signal = true
			operand = false
		case c == '*' || c == '/' || c == '=' || c == '_' || c == '^' || c == ',':
			if !operand {
				return false
			}
			signal = true
			operand = false
		default:
			return false
		}
	}
	return signal && depth == 0 && operand
}
