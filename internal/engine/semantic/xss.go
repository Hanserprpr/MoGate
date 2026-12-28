package semantic

import (
	"encoding/json"
	"html"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"mogate/internal/model"
)

var (
	breakoutEvent = regexp.MustCompile(`(?i)(?:/{2,}|(?:^\s*|[\w)])['"]\s*|['"]\s*autofocus[\s/]+)on[a-z]{3,}\s*=\s*[^\s>]`)
	jsKeyword     = regexp.MustCompile(`(?i)^(?:void|alert|confirm|prompt|eval|fetch|document|window|location|function|return|throw|new|import|top|self|parent)\b`)
	eventCode     = regexp.MustCompile(`(?i)(?:^|[\s/'"\x60])on[a-z]{3,}\s*=\s*['"]?\s*(?:(?:alert|confirm|prompt|eval|fetch|document|window|location|top|self|parent|this|throw|import|function|reflect|settimeout|setinterval|atob|string|open|print|console)\b|[a-z_$][\w$]*\s*[(\x60\[])`)
	shortTag      = regexp.MustCompile(`(?i)([a-z])(?:<[a-z]{1,4}>)+`)
	eventAttr     = regexp.MustCompile(`(?i)\bon[a-z]+\s*=`)
)

// Consume the entire digit run, even after overflow. CSS and JS callers
// can restrict the length by passing a bounded slice.
func xssDigits(v string, base rune) (rune, int) {
	var n rune
	for i := 0; i < len(v); i++ {
		var d rune
		switch c := v[i]; {
		case digit(c):
			d = rune(c - '0')
		case base == 16 && c|32 >= 'a' && c|32 <= 'f':
			d = rune(c|32) - 'a' + 10
		default:
			return n, i
		}
		if n <= utf8.MaxRune {
			n = n*base + d
		}
	}
	return n, len(v)
}

func htmlPass(v string) string {
	if !strings.Contains(v, "&#") {
		return html.UnescapeString(v)
	}
	// Decode named references only between numeric references so newly
	// produced ampersands are not reinterpreted in the same pass.
	var b strings.Builder
	b.Grow(len(v))
	for {
		head, tail, ok := strings.Cut(v, "&#")
		b.WriteString(html.UnescapeString(head))
		if !ok {
			return b.String()
		}
		base := rune(10)
		digits := tail
		if len(tail) > 0 && tail[0]|32 == 'x' {
			base = 16
			digits = tail[1:]
		}
		n, size := xssDigits(digits, base)
		if size == 0 {
			b.WriteString("&#")
			v = tail
			continue
		}
		v = strings.TrimPrefix(digits[size:], ";")
		switch {
		case n == 0 || !utf8.ValidRune(n):
			b.WriteRune(utf8.RuneError)
		case n >= 0x80 && n <= 0x9f:
			// Reuse the standard library's Windows-1252 replacement table.
			b.WriteString(html.UnescapeString("&#" + tail[:len(tail)-len(v)]))
		default:
			b.WriteRune(n)
		}
	}
}

func unescapeHTML(v string) string {
	for range 3 {
		if !strings.Contains(v, "&") {
			break
		}
		next := htmlPass(v)
		if next == v {
			break
		}
		v = next
	}
	return v
}

func compactScheme(v string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return -1
		}
		return unicode.ToLower(r)
	}, v)
}

func scriptScheme(v string) bool {
	compact := compactScheme(v)
	return strings.Contains(compact, "javascript:") || strings.Contains(compact, "vbscript:")
}

func executable(v string) bool {
	if !strings.ContainsAny(v, ":&") {
		return false
	}
	if !strings.ContainsAny(v, "<>") && strings.Contains(v, "%") {
		v = decode(v)
	}
	v = unescapeHTML(v)
	// Fold whitespace in the scheme only. The space immediately after
	// the colon distinguishes a title from a standalone URI.
	compact := compactScheme(v)
	if dataScheme(compact) {
		return true
	}
	if !strings.Contains(compact, "javascript:") && !strings.Contains(compact, "vbscript:") {
		return false
	}
	// Syntax anywhere after the first scheme also covers all later schemes.
	// Test it only once, even for long lists of title fragments.
	checkedSyntax := false
	for {
		prefix, tail, ok := strings.Cut(v, ":")
		if !ok {
			return false
		}
		folded := compactScheme(prefix)
		if strings.HasSuffix(folded, "javascript") || strings.HasSuffix(folded, "vbscript") {
			if !checkedSyntax {
				checkedSyntax = true
				if strings.ContainsAny(tail, "()=;\x60[.%&<>{}\\'\"") || strings.Contains(tail, "//") || strings.Contains(tail, "/*") {
					return true
				}
			}
			text := strings.TrimLeftFunc(tail, unicode.IsSpace)
			if text != "" && (text == tail || jsKeyword.MatchString(text)) {
				return true
			}
		}
		v = tail
	}
}

func VerifySafe941210(v string) bool {
	v = unescapeHTML(decode(v))
	if strings.ContainsAny(v, "<>") || executable(v) || suspicious(v) {
		return false
	}
	s := scan{cfg: model.DefaultSemanticConfig()}
	s.inspect(v)
	return s.best.Score == 0
}

func formatting(tag string) bool {
	switch tag {
	case "p", "strong", "em", "b", "i", "u", "s", "br", "hr", "ul", "ol", "li", "span", "div", "h1", "h2", "h3", "h4", "h5", "h6", "code", "pre", "blockquote":
		return true
	}
	return false
}
func skipSpace(v string) string {
	for len(v) > 0 && v[0] <= ' ' {
		v = v[1:]
	}
	return v
}

func VerifySafe941320(val string) bool {
	v := decode(val)
	// URL and filesystem references need separate validation. Formatting
	// alone cannot establish that those references are safe.
	if strings.Contains(v, "://") || strings.Contains(v, "\\") {
		return false
	}
	return strings.TrimSpace(v) != "" && !suspicious(v) && (*scan)(nil).xss(v)
}

// A cursor can be copied for bounded lookahead without storing a token
// slice. Quoted tokens keep their delimiters to distinguish names from data.
type jsCursor string

// Only ASCII escapes can contribute to the sink names below.
func jsIdentifier(v string) (string, int) {
	var b strings.Builder
	i, start := 0, 0
	for i < len(v) {
		if jsWord(v[i]) {
			i++
			continue
		}
		if !strings.HasPrefix(v[i:], "\\u") {
			break
		}
		j := i + 2
		braced := j < len(v) && v[j] == '{'
		if braced {
			j++
		}
		end := len(v)
		if !braced {
			end = min(end, j+4)
		}
		n, size := xssDigits(v[j:end], 16)
		j += size
		if size == 0 || n > 127 || !jsWord(byte(n)) {
			break
		}
		if braced {
			if j == len(v) || v[j] != '}' {
				break
			}
			j++
		} else if size != 4 {
			break
		}
		b.WriteString(v[start:i])
		b.WriteByte(byte(n))
		i, start = j, j
	}
	name := v[:i]
	if start != 0 {
		b.WriteString(v[start:i])
		name = b.String()
	}
	if name != "Function" {
		name = strings.ToLower(name)
	}
	return name, i
}

// Stop at interpolation boundaries. The caller resumes template text
// after the corresponding closing brace, without recursive tokenization.
func jsQuoted(v string, quote byte) (size int, closed, interpolation bool) {
	for i := 0; i < len(v); i++ {
		switch {
		case v[i] == quote:
			return i + 1, true, false
		case v[i] == '\\' && i+1 < len(v):
			i++
		case quote == '`' && strings.HasPrefix(v[i:], "${"):
			return i + 2, false, true
		case quote != '`' && (v[i] == '\n' || v[i] == '\r'):
			return i + 1, false, false
		}
	}
	return len(v), false, false
}

func (c *jsCursor) next() string { return c.token(nil) }

type jsQuoteState struct{ interpolation, incomplete bool }

func (c *jsCursor) token(state *jsQuoteState) string {
	for {
		v := skipSpace(string(*c))
		if v == "" {
			*c = ""
			return ""
		}
		if strings.HasPrefix(v, "/*") {
			_, rest, _ := strings.Cut(v[2:], "*/")
			*c = jsCursor(rest)
			continue
		}
		if strings.HasPrefix(v, "//") {
			i := strings.IndexAny(v, "\r\n")
			if i < 0 {
				*c = ""
				return ""
			}
			*c = jsCursor(v[i:])
			continue
		}
		i := 1
		switch v[0] {
		case '"', '\'', '`':
			size, closed, interp := jsQuoted(v[1:], v[0])
			i += size
			if state != nil {
				state.interpolation = interp
				state.incomplete = !closed && !interp
			}
		case '?':
			if strings.HasPrefix(v, "?.") {
				i++
			}
		case '=':
			if strings.HasPrefix(v, "==") || strings.HasPrefix(v, "=>") {
				i++
			}
		default:
			if jsWord(v[0]) || v[0] == '\\' {
				if name, size := jsIdentifier(v); size > 0 {
					*c = jsCursor(v[size:])
					return name
				}
			}
		}
		*c = jsCursor(v[i:])
		return v[:i]
	}
}

func jsWord(b byte) bool { return alpha(b) || digit(b) || b == '_' || b == '$' }

func jsLiteral(v string) bool {
	return len(v) >= 2 && (v[0] == '\'' || v[0] == '"' || v[0] == '`') && v[len(v)-1] == v[0]
}

// Fold ASCII property names only. Never evaluate an expression or allocate
// a buffer proportional to the size of a computed property.
func appendJSString(dst []byte, part string) (int, bool) {
	if !jsLiteral(part) {
		return 0, false
	}
	v := part[1 : len(part)-1]
	if !strings.Contains(v, "\\") {
		return copy(dst, v), len(v) <= len(dst)
	}
	n := 0
	for v != "" {
		if n == len(dst) {
			return 0, false
		}
		r, _, rest, err := strconv.UnquoteChar(v, part[0])
		if err != nil || r > 127 {
			return 0, false
		}
		dst[n], n, v = byte(r), n+1, rest
	}
	return n, true
}

func (c *jsCursor) property() string {
	var name [24]byte
	n := 0
	for {
		part := c.next()
		array := part == "["
		if array {
			part = c.next()
		}
		if !array && part == "string" && c.next() == "." && c.next() == "fromcharcode" && c.next() == "(" {
			for {
				code, err := strconv.ParseUint(c.next(), 0, 7)
				if err != nil || n == len(name) {
					return ""
				}
				name[n], n = byte(code), n+1
				switch c.next() {
				case ",":
					continue
				case ")":
				default:
					return ""
				}
				break
			}
		} else {
			size, ok := appendJSString(name[n:], part)
			if !ok {
				return ""
			}
			n += size
		}
		if array && (c.next() != "]" || c.next() != "[" || c.next() != "0" || c.next() != "]") {
			return ""
		}
		switch c.next() {
		case "]":
			return strings.ToLower(string(name[:n]))
		case "+":
			continue
		default:
			return ""
		}
	}
}

func (c *jsCursor) member(sep string) string {
	if sep == "[" {
		return c.property()
	}
	if sep == "." || sep == "?." {
		name := c.next()
		if sep == "?." && name == "[" {
			return c.property()
		}
		return name
	}
	return ""
}

func jsInvoke(c jsCursor, timer bool) bool {
	t := c.next()
	for i := 0; i < 8 && t == ")"; i++ {
		t = c.next()
	}
	if t == "]" && c.next() == "[" && c.next() == "0" && c.next() == "]" {
		t = c.next()
	}
	if t == "?." || t == "." {
		member := c.next()
		switch {
		case t == "?." && member == "(":
			t = "("
		case member == "bind":
			if c.next() != "(" {
				return false
			}
			depth := 1
			for i := 0; i < 32 && depth > 0; i++ {
				switch c.next() {
				case "(":
					depth++
				case ")":
					depth--
				case "":
					return false
				}
			}
			return depth == 0 && c.next() == "("
		case member == "call" || member == "apply":
			t = c.next()
		default:
			return false
		}
	}
	if strings.HasPrefix(t, "`") {
		return true
	}
	if t != "(" {
		return false
	}
	if !timer {
		return true
	}
	arg := c.next()
	return jsLiteral(arg) || len(arg) > 0 && jsWord(arg[0]) && jsInvoke(c, false)
}

func jsMemberSink(receiver string, c jsCursor) bool {
	// A bare location= field is common in query strings. Require a
	// decoding call there, or an explicit member assignment below.
	sep := c.next()
	if receiver == "location" && sep == "=" {
		return c.next() == "atob" && jsInvoke(c, false)
	}
	m := c.member(sep)
	switch receiver {
	case "document":
		switch m {
		case "cookie", "domain":
			return true
		case "createelement":
			if c.next() == "(" {
				var tag [6]byte
				n, ok := appendJSString(tag[:], c.next())
				return ok && strings.EqualFold(string(tag[:n]), "script")
			}
		case "open", "write", "writeln", "execcommand":
			return jsInvoke(c, false)
		case "location":
			return true
		}
	case "location":
		return m == "href" && c.next() == "=" || (m == "assign" || m == "replace") && jsInvoke(c, false)
	case "object", "constructor":
		return m == "constructor" && jsInvoke(c, false)
	case "reflect":
		return (m == "apply" || m == "construct") && jsInvoke(c, false)
	default:
		switch m {
		case "location":
			return true
		case "document":
			return jsMemberSink("document", c)
		case "alert", "confirm", "prompt", "eval", "execscript", "function", "Function", "settimeout", "setinterval", "setimmediate", "mssetimmediate", "fetch", "open", "atob", "unescape", "constructor":
			return jsInvoke(c, false)
		}
	}
	return false
}

func jsSink(v string) bool { return scanJS(v, true) }

func scanJS(v string, recoverQuote bool) bool {
	c := jsCursor(v)
	prev := ""
	var templates []int
	depth := 0
	event := false
	for {
		var state jsQuoteState
		t := c.token(&state)
		if t == "" {
			return false
		}
		if state.interpolation {
			templates = append(templates, depth)
			prev = "{"
			continue
		}
		// Revisit only disjoint unterminated literals, never every suffix.
		if recoverQuote && state.incomplete && len(t) > 1 && strings.IndexByte(";)}],+-*/!~?:&|^=", t[1]) >= 0 && scanJS(t[1:], false) {
			return true
		}
		look := c
		switch t {
		case "{":
			depth++
		case "}":
			if n := len(templates); n > 0 && templates[n-1] == depth {
				size, _, interp := jsQuoted(string(c), '`')
				c = c[size:]
				if !interp {
					templates = templates[:n-1]
				}
			} else if depth > 0 {
				depth--
			}
		case "Function":
			if jsInvoke(look, false) || look.next() == "." && look.next() == "prototype" && look.next() == "." && look.next() == "constructor" && jsInvoke(look, false) {
				return true
			}
		case "alert", "confirm", "prompt", "eval", "execscript", "setimmediate", "mssetimmediate":
			if prev != "function" && jsInvoke(look, false) {
				return true
			}
		case "settimeout", "setinterval":
			if jsInvoke(look, true) {
				return true
			}
		case "image":
			if prev == "new" && look.next() == "(" && look.next() == ")" && look.next() == "." && look.next() == "src" && look.next() == "=" {
				return true
			}
		case "find", "map", "filter", "foreach", "some", "every", "findindex":
			if prev == "." && look.next() == "(" {
				switch look.next() {
				case "alert", "confirm", "prompt", "eval", "Function":
					return true
				}
			}
		case "insertadjacenthtml":
			if (prev == "." || prev == "?.") && jsInvoke(look, false) {
				return true
			}
		case "innerhtml", "outerhtml", "srcdoc":
			if (prev == "." || prev == "?.") && look.next() == "=" {
				return true
			}
		case "document", "location", "window", "self", "top", "parent", "globalthis", "frames", "this", "object", "reflect":
			if jsMemberSink(t, look) {
				return true
			}
		case "constructor":
			if (prev == "." || prev == "?.") && jsMemberSink(t, look) {
				return true
			}
		case "import", "fetch":
			if look.next() == "(" {
				arg := look.next()
				if jsLiteral(arg) {
					u := compactScheme(arg[1 : len(arg)-1])
					if strings.HasPrefix(u, "//") || strings.Contains(u, "://") || strings.HasPrefix(u, "data:") {
						return true
					}
				}
			}
		case "onerror", "onload":
			if look.next() == "=" {
				event = true
				switch look.next() {
				case "alert", "confirm", "prompt", "eval", "Function", "settimeout", "setinterval":
					return true
				}
			}
		case "throw":
			if event {
				return true
			}
		}
		prev = t
	}
}

// Both HTML event patterns require a contiguous "on" before an equals
// sign. Work on the tokenizer's already decoded text, including partial
// words, and leave event boundaries to the original expressions.
func eventAssignment(v string) bool {
	end := strings.LastIndexByte(v, '=')
	for i := 1; i < end; i++ {
		if v[i-1]|32 == 'o' && v[i]|32 == 'n' {
			return true
		}
	}
	return false
}

// JS calls, assignments, template literals and computed members keep
// the full tokenizer. Only cookie, domain and location reads are sinks
// without those delimiters. A JS identifier can contain an escape.
func jsTextCandidate(v string) bool {
	if strings.ContainsAny(v, "([=\x60") {
		return true
	}
	if !strings.Contains(v, ".") {
		return false
	}
	if strings.Contains(v, "\\") {
		return true
	}
	for i := 0; i+6 <= len(v); i++ {
		switch v[i] | 32 {
		case 'c':
			if foldPrefix(v[i:], "cookie") {
				return true
			}
		case 'd':
			if foldPrefix(v[i:], "domain") {
				return true
			}
		case 'l':
			if foldPrefix(v[i:], "location") {
				return true
			}
		}
	}
	return false
}

func inspectXSSText(v string, hit xssHit) {
	start := skipSpace(v)
	// Quoted values in a complete JSON container are data here. The
	// request extractor independently inspects their decoded contents.
	if eventAssignment(v) && (eventCode.MatchString(v) || breakoutEvent.MatchString(v)) &&
		!((start[0] == '{' || start[0] == '[') && json.Valid([]byte(start))) {
		hit("event-handler", "Injected HTML event handler", 95)
	}
	if executable(v) {
		hit("js-uri", "Executable URI scheme", 95)
	}
	if !jsTextCandidate(v) {
		return
	}
	// Template interpolations have already been tokenized as expressions.
	// Reinterpreting their literal segments as code also doubles the scan.
	recoverStart := len(start) > 1 && strings.IndexByte("'\"`}])", start[0]) >= 0
	if recoverStart && start[0] == '`' {
		_, _, interpolation := jsQuoted(start[1:], '`')
		recoverStart = !interpolation
	}
	if jsSink(v) || recoverStart && jsSink(start[1:]) {
		hit("js-call", "JavaScript execution sink", 90)
	}
}

func (s *scan) xss(v string) bool {
	if !strings.ContainsAny(v, "<&:(=.[`") {
		return true
	}
	u := unescapeHTML(v)
	safe := true
	hit := func(id, msg string, score int) {
		safe = false
		if s != nil {
			s.hit("XSS", "sem-xss-"+id, msg, v, score)
		}
	}
	if strings.Contains(u, "=") && strings.Contains(u, "<") && shortTag.MatchString(u) {
		flat := shortTag.ReplaceAllString(u, "$1")
		if eventAttr.MatchString(flat) && !eventAttr.MatchString(u) {
			hit("event-handler", "Split HTML event attribute", 95)
		}
	}
	t := htmlTokenizer{src: u}
	return t.walk(hit) && safe
}
