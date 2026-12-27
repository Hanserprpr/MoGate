package semantic

import "strings"

type htmlAttr struct{ Name, Value string }
type htmlElement struct {
	Tag              string
	Attrs            []htmlAttr
	SelfClosing, Raw bool
}

const (
	maxHTMLElements = 256
	maxHTMLAttrs    = 1024
)

// Fold HTML names while preserving case-sensitive JS in data. Tokens borrow the
// input. Recovery at '<' leaves the next tag open for the data state.
type htmlTokenizer struct {
	src             string
	elements, attrs int
	incomplete      bool
}

func htmlSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'
}

func (t *htmlTokenizer) spaces() {
	for len(t.src) > 0 && htmlSpace(t.src[0]) {
		t.src = t.src[1:]
	}
}

func htmlNameNoise(c byte) bool { return c < 32 || c == 127 || c == '\\' }

func foldHTMLName(v string) string {
	return strings.Map(func(r rune) rune {
		if r < 128 && htmlNameNoise(byte(r)) {
			return -1
		}
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, v)
}

func activeHTMLName(name string, attr bool) bool {
	if attr {
		return eventName(name) || urlAttr(name) || name == "style" || name == "srcdoc" ||
			name == "rel" || name == "http-equiv" || name == "content" || name == "attributename"
	}
	switch name {
	case "script", "object", "embed", "applet", "iframe", "frame", "svg", "math", "style", "meta", "link", "base",
		"isindex", "bgsound", "xml", "vmlframe", "ilayer", "layer", "animate", "set", "use", "foreignobject":
		return true
	}
	return false
}

func (t *htmlTokenizer) name(attr bool) string {
	v := t.src
	i := 0
	dirty := false
	for i < len(v) && !htmlSpace(v[i]) && v[i] != '/' && v[i] != '>' && v[i] != '<' && !(attr && v[i] == '=') {
		dirty = dirty || htmlNameNoise(v[i])
		i++
	}
	t.src = v[i:]
	name := v[:i]
	if dirty {
		t.incomplete = true
		name = foldHTMLName(name)
	} else {
		name = strings.ToLower(name)
	}
	// Tabs and line breaks normally separate attributes. Only rejoin
	// fragments when they form a sensitive name, with bounded lookahead.
	if i < len(v) && v[i] < 32 && (!activeHTMLName(name, attr) || attr && eventName(name)) {
		j := i
		for j < len(v) && j < 128 && (htmlNameNoise(v[j]) || alpha(v[j]) || v[j] == '-' || v[j] == ':') {
			j++
			if j == len(v) || htmlSpace(v[j]) || strings.IndexByte("=/><", v[j]) >= 0 {
				if joined := foldHTMLName(v[:j]); joined != name && activeHTMLName(joined, attr) {
					t.src, t.incomplete = v[j:], true
					return joined
				}
			}
		}
	}
	return name
}

// Preserve slashes in paths and schemes unless they introduce another
// name=value pair. Lookahead never passes the next slash.
func slashAttr(v string) bool {
	i := 1
	for i < len(v) && (alpha(v[i]) || digit(v[i]) || htmlNameNoise(v[i]) && !htmlSpace(v[i]) || v[i] == '-' || v[i] == ':') {
		i++
	}
	return i > 1 && strings.HasPrefix(skipSpace(v[i:]), "=")
}

func (t *htmlTokenizer) value() string {
	t.spaces()
	v := t.src
	if v == "" {
		return ""
	}
	switch v[0] {
	case '"', '\'', '`':
		value, rest, ok := strings.Cut(v[1:], v[:1])
		t.src = rest
		if !ok {
			t.incomplete = true
		}
		return value
	}
	i := 0
	for i < len(v) && !htmlSpace(v[i]) && v[i] != '>' && v[i] != '<' {
		if v[i] == '/' && (strings.HasPrefix(v[i:], "/>") || slashAttr(v[i:])) {
			break
		}
		i++
	}
	t.src = v[i:]
	return v[:i]
}

func (t *htmlTokenizer) tag() htmlElement {
	e := htmlElement{Tag: t.name(false)}
	e.Raw = e.Tag == "style" || e.Tag == "script"
	for {
		t.spaces()
		switch {
		case t.src == "" || t.src[0] == '<':
			t.incomplete = true
			return e
		case strings.HasPrefix(t.src, "/>"):
			t.src = t.src[2:]
			e.SelfClosing = true
			return e
		case t.src[0] == '>':
			t.src = t.src[1:]
			return e
		case t.src[0] == '/' || t.src[0] == '=':
			t.incomplete = true
			t.src = t.src[1:]
			continue
		}
		if t.attrs >= maxHTMLAttrs {
			t.incomplete = true
			t.src = ""
			return e
		}
		t.attrs++
		a := htmlAttr{Name: t.name(true)}
		t.spaces()
		if strings.HasPrefix(t.src, "=") {
			t.src = t.src[1:]
			a.Value = t.value()
		}
		e.Attrs = append(e.Attrs, a)
	}
}

func (t *htmlTokenizer) declaration() {
	t.incomplete = true // declarations never establish a formatting proof
	switch {
	case strings.HasPrefix(t.src, "!--"):
		t.src = t.src[3:]
		if strings.HasPrefix(t.src, "->") || strings.HasPrefix(t.src, ">") {
			_, t.src, _ = strings.Cut(t.src, ">")
			return
		}
		for t.src != "" {
			head, tail, _ := strings.Cut(t.src, ">")
			t.src = tail
			if strings.HasSuffix(head, "--") || strings.HasSuffix(head, "--!") {
				return
			}
		}
	case len(t.src) >= 8 && strings.EqualFold(t.src[:8], "![cdata["):
		_, t.src, _ = strings.Cut(t.src, "]]>")
	default:
		_, t.src, _ = strings.Cut(t.src, ">")
	}
}

func (t *htmlTokenizer) rawText(tag string) string {
	v := t.src
	end := "</" + tag
	for {
		i := strings.Index(t.src, "</")
		if i < 0 {
			t.incomplete = true
			t.src = ""
			return v
		}
		t.src = t.src[i:]
		if len(t.src) < len(end) || !strings.EqualFold(t.src[:len(end)], end) {
			t.src = t.src[2:]
			continue
		}
		rest := t.src[len(end):]
		if rest == "" || htmlSpace(rest[0]) || rest[0] == '>' || rest[0] == '/' {
			return v[:len(v)-len(t.src)]
		}
		t.src = rest
	}
}

func eventName(name string) bool {
	if len(name) <= 2 || !strings.HasPrefix(name, "on") {
		return false
	}
	for i := 2; i < len(name); i++ {
		if !alpha(name[i]) {
			return false
		}
	}
	return true
}

func urlAttr(name string) bool {
	switch name {
	case "href", "src", "action", "formaction", "xlink:href", "data", "poster", "background", "cite", "from", "to", "values":
		return true
	}
	return false
}

func cssUnescape(v string) string {
	if !strings.Contains(v, "\\") {
		return v
	}
	var out strings.Builder
	out.Grow(len(v))
	for {
		head, tail, ok := strings.Cut(v, "\\")
		out.WriteString(head)
		if !ok || tail == "" {
			return out.String()
		}
		n, size := xssDigits(tail[:min(len(tail), 6)], 16)
		v = tail[size:]
		if size == 0 {
			if !htmlSpace(v[0]) {
				out.WriteByte(v[0])
			}
			v = v[1:]
			continue
		}
		out.WriteRune(n)
		// compactScheme also removes the optional whitespace terminator.
	}
}

func activeCSS(v string) bool {
	v = compactScheme(cssUnescape(v))
	if strings.Contains(v, "/*") {
		var b strings.Builder
		for {
			head, rest, ok := strings.Cut(v, "/*")
			b.WriteString(head)
			if !ok {
				break
			}
			_, v, _ = strings.Cut(rest, "*/")
		}
		v = b.String()
	}
	return strings.Contains(v, "-moz-binding:") || strings.Contains(v, "expression(") || strings.Contains(v, "behavior:") || strings.Contains(v, "@import") ||
		strings.Contains(v, "url(") && (scriptScheme(v) || strings.Contains(v, "data:"))
}

func dataScheme(v string) bool {
	_, rest, ok := strings.Cut(v, "data:")
	if !ok {
		return false
	}
	for _, mime := range []string{"text/html", "application/xhtml+xml", "image/svg+xml", "text/javascript", "application/javascript"} {
		if strings.Contains(v, "data:"+mime) {
			return true
		}
	}
	_, body, ok := strings.Cut(rest, ",")
	return ok && strings.Contains(body, "<script")
}

type xssHit func(string, string, int)

func externalHTMLURL(u string) bool {
	return strings.HasPrefix(u, "//") || strings.HasPrefix(u, "http:") || strings.HasPrefix(u, "https:")
}

func (e htmlElement) evaluate(noscript, svg bool, hit xssHit) {
	frame := e.Tag == "iframe" || e.Tag == "frame"
	localFrame := false
	var externalLink, resourceLink bool
	switch e.Tag {
	case "script":
		hit("script-tag", "HTML script element", 95)
	case "animate", "set", "foreignobject":
		if svg {
			hit("dangerous-tag", "Active SVG element", 90)
		}
	case "object", "embed", "applet":
		hit("dangerous-tag", "Active HTML element", 90)
	case "img", "iframe", "svg":
		if noscript {
			hit("dangerous-tag", "Active noscript content", 90)
		}
	}
	for _, a := range e.Attrs {
		name, v := a.Name, strings.ToLower(unescapeHTML(a.Value))
		switch {
		case eventName(name) || (e.Tag == "set" || e.Tag == "animate") && name == "attributename" && eventName(strings.TrimSpace(v)):
			hit("event-handler", "HTML event handler", 95)
		case name == "style" && activeCSS(v):
			hit("style", "Executable inline CSS", 90)
		case e.Tag == "link" && name == "rel":
			for rel := range strings.FieldsSeq(v) {
				switch rel {
				case "import":
					hit("dangerous-tag", "HTML import", 90)
				case "stylesheet", "preload":
					resourceLink = true
				}
			}
		case e.Tag == "meta" && name == "content":
			u := compactScheme(v)
			if _, target, ok := strings.Cut(u, "url="); ok {
				target = strings.TrimLeft(target, "\"'")
				if scriptScheme(target) || strings.HasPrefix(target, "data:") || strings.HasPrefix(target, "//") {
					hit("js-uri", "Executable refresh URI", 95)
				}
			}
		case name == "srcdoc",
			e.Tag == "isindex" && (name == "action" || name == "formaction"),
			name == "src" && (e.Tag == "bgsound" || e.Tag == "xml" || e.Tag == "vmlframe" || e.Tag == "ilayer" || e.Tag == "layer"),
			e.Tag == "base" && name == "href",
			e.Tag == "meta" && name == "http-equiv" && (compactScheme(v) == "refresh" || compactScheme(v) == "set-cookie"):
			hit("dangerous-tag", "Active HTML element", 90)
		case urlAttr(name):
			u := compactScheme(v)
			if e.Tag == "link" && name == "href" && externalHTMLURL(u) {
				externalLink = true
			}
			switch {
			case e.Tag == "link" && name == "href" && strings.HasPrefix(u, "data:"):
				hit("dangerous-tag", "Embedded link content", 90)
			case e.Tag == "use" && (name == "href" || name == "xlink:href") && (strings.HasPrefix(u, "data:") ||
				externalHTMLURL(u) && strings.Contains(u, "#")):
				hit("dangerous-tag", "Embedded SVG reference", 90)
			case strings.Contains(u, "javascript:") || strings.Contains(u, "vbscript:") || dataScheme(u) ||
				strings.HasPrefix(u, "data:") && (name == "action" || name == "formaction" || name == "href" || name == "xlink:href"):
				hit("js-uri", "Executable attribute URI", 95)
			case frame && name == "src":
				if u != "" && !strings.HasPrefix(u, "//") && !strings.ContainsAny(u, ":\\") {
					localFrame = true
				} else {
					hit("dangerous-tag", "Untrusted frame source", 90)
				}
			}
		}
	}
	if externalLink && resourceLink {
		hit("dangerous-tag", "External link resource", 90)
	}
	if frame && !localFrame {
		hit("dangerous-tag", "Active frame element", 90)
	}
}

// Stream data and elements separately so comments and quoted attributes
// cannot manufacture JavaScript calls. Template contents remain inspectable.
func (t *htmlTokenizer) walk(hit xssHit) bool {
	noscript := false
	svgDepth := 0
	for t.src != "" {
		data, rest, ok := strings.Cut(t.src, "<")
		inspectXSSText(data, hit)
		if !ok {
			break
		}
		t.src = rest
		if strings.HasPrefix(rest, "!") || strings.HasPrefix(rest, "?") {
			t.declaration()
			continue
		}
		end := strings.HasPrefix(rest, "/")
		if end {
			t.src = rest[1:]
		}
		for len(t.src) > 0 && htmlNameNoise(t.src[0]) {
			t.incomplete = true
			t.src = t.src[1:]
		}
		if t.src == "" || !alpha(t.src[0]) {
			t.incomplete = true
			continue
		}
		if t.elements >= maxHTMLElements {
			return false
		}
		t.elements++
		e := t.tag()
		if !formatting(e.Tag) || len(e.Attrs) > 0 {
			t.incomplete = true
		}
		if e.Tag == "noscript" {
			noscript = !end
		}
		if e.Tag == "svg" {
			if end {
				svgDepth = max(0, svgDepth-1)
			} else if !e.SelfClosing {
				svgDepth++
			}
		}
		if end {
			if e.Tag == "script" {
				hit("script-breakout", "Script closing tag", 90)
			}
			continue
		}
		e.evaluate(noscript, svgDepth > 0, hit)
		if e.Raw {
			body := t.rawText(e.Tag)
			if e.Tag == "style" && activeCSS(body) {
				hit("style", "Executable stylesheet", 90)
			}
		}
	}
	return !t.incomplete
}
