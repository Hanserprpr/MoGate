package semantic

import (
	"bytes"
	"encoding/xml"
	"net/http"
	"strconv"
	"strings"
	"unicode"

	"mogate/internal/model"
)

// Called only after a positive structural finding. This is deliberately
// narrower than an administrator's field binding: one complete document in
// a bounded write, no query, no ambiguous alternate interpretation, and
// only simple metadata alongside it. No endpoint, field name or client
// assertion establishes that a server will safely execute the contents.
const (
	documentBytes  = 16 << 10
	documentDepth  = 6
	documentFields = 24
	metadataBytes  = 128
)

type documentProof struct {
	kind         editorKind
	value        string
	source, path string
	count        int
	formKeys     map[string]bool
}

func documentName(name string) bool {
	if len(name) == 0 || len(name) > 64 || !alpha(name[0]) || sensitiveText(name) {
		return false
	}
	for i := 1; i < len(name); i++ {
		if !nameByte(name[i]) && name[i] != '-' {
			return false
		}
	}
	return true
}

func (d *documentProof) addField() bool {
	d.count++
	return d.count <= documentFields
}

func (e *editorScope) matchDocument(source, key, value string) editorKind {
	d := e.document
	switch source {
	case "json":
		if key == "" || key[0] != '/' {
			e.invalid = true
			return noEditor
		}
	case "xml":
		for segment := range strings.SplitSeq(strings.TrimPrefix(key, "/"), "/") {
			if !documentName(segment) || !d.addField() || d.count > documentDepth {
				e.invalid = true
				return noEditor
			}
		}
	case "form", "multipart":
		if !documentName(key) || !d.addField() {
			e.invalid = true
			return noEditor
		}
		if d.formKeys == nil {
			d.formKeys = make(map[string]bool)
		}
		folded := strings.ToLower(key)
		if d.formKeys[folded] {
			e.invalid = true
			return noEditor
		}
		d.formKeys[folded] = true
	default:
		e.invalid = true
		return noEditor
	}
	if value != d.value {
		// Siblings are still scanned even if they meet this cheap grammar.
		// No additional expression, encoded field or second document.
		if !documentMetadata(value) {
			e.invalid = true
		}
		return noEditor
	}
	if d.path != "" {
		e.invalid = true
		return noEditor
	}
	d.source, d.path = source, key
	return d.kind
}

func documentMetadata(value string) bool {
	if len(value) > metadataBytes || strings.Contains(value, "--") || sensitiveText(value) {
		return false
	}
	for i := 0; i < len(value); i++ {
		if !nameByte(value[i]) && value[i] != ' ' && value[i] != '-' {
			return documentLabel(value)
		}
	}
	_, encoded := tryDecodeBase64(value)
	return !encoded
}

// A title or timestamp is a sibling, never an additional document.
// Permit scripts other than ASCII and decimal/time separators, but no
// selectors, links, syntax delimiters, width variants or invisible text.
// The ordinary detectors still process the entire value independently.
func documentLabel(value string) bool {
	if stripZeroWidth(value) != value || foldWide(value) != value {
		return false
	}
	var decimal, letter bool
	for i, r := range value {
		switch {
		case unicode.IsLetter(r):
			letter = true
			continue
		case r == '.' || r == ':':
			if i == 0 || i+1 == len(value) || !digit(value[i-1]) || !digit(value[i+1]) || r == '.' && decimal {
				return false
			}
			decimal = decimal || r == '.'
		case unicode.IsDigit(r) || strings.ContainsRune(" _-–—·、・", r):
		default:
			return false
		}
	}
	return decimal || letter || strings.Contains(value, ":")
}

// A form can also be inspected as an assembled key/value string when
// normalizing typography. Explain only an exact, delimited repetition
// of the verified action text. Check both views independently. No other
// braces or legacy expression may join across the parameter boundary.
func (d *documentProof) repeatedDisplay(raw string) bool {
	pair := d.path + "=" + foldWide(d.value)
	exact := func(v string) bool {
		before, after, ok := strings.Cut(v, pair)
		return ok && (before == "" || strings.HasSuffix(before, "&")) && (after == "" || strings.HasPrefix(after, "&")) &&
			!strings.ContainsAny(before, "{}") && !strings.ContainsAny(after, "{}") &&
			foldWide(v) == v && !templateExpr.MatchString(v)
	}
	normalized := decode(raw)
	return exact(raw) && (normalized == raw || exact(normalized))
}

// The body limit alone does not bound reinspection of headers or path
// segments. Decline review, without reducing ordinary inspection coverage.
func documentHeaders(r *http.Request) bool {
	if len(r.URL.Path) > 2048 || len(r.Header) > 64 || len(r.Header.Values("User-Agent")) > 1 ||
		len(r.Header.Values("X-Middleware-Subrequest")) != 0 {
		return false
	}
	remaining, count := documentBytes-len(r.Host)-len(r.URL.Path), 64
	for name, values := range r.Header {
		if len(values) == 0 || len(values) > count || len(name) > remaining || http.CanonicalHeaderKey(name) != name {
			return false
		}
		count -= len(values)
		for _, v := range values {
			remaining -= len(name) + len(v)
			if remaining < 0 {
				return false
			}
		}
	}
	return remaining >= 0
}

// Only consider the original request, with one known-length, UTF-8 body.
// Admit JSON layout escapes and the HTML-safe comparisons emitted by
// encoding/json. Escaped quotes require a verified presentation format.
// None of these may appear in a valid document field name or metadata.
func documentEnvelope(r *http.Request, quotedFormat bool) bool {
	if quotedFormat {
		return documentEnvelopeWithEscape(r, `\"`)
	}
	return documentEnvelopeWithEscape(r, "")
}

func documentEnvelopeWithEscape(r *http.Request, extraEscape string) bool {
	if r == nil || r.URL == nil || r.Body == nil || r.Body == http.NoBody ||
		(r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodPatch) ||
		r.ContentLength <= 0 || r.ContentLength > documentBytes || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 ||
		r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || r.URL.Opaque != "" ||
		!documentHeaders(r) || r.URL.Path == "" || r.URL.Path[0] != '/' || r.URL.EscapedPath() != r.URL.Path ||
		r.RequestURI != "" && r.RequestURI != r.URL.Path ||
		len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 ||
		len(r.Header.Values("Transfer-Encoding")) != 0 || len(r.Header.Values("Trailer")) != 0 ||
		isSensitivePath(r.URL.Path) || scannerToken.MatchString(r.UserAgent()) {
		return false
	}
	if h := r.Header.Values("Content-Length"); len(h) > 1 || len(h) == 1 && h[0] != strconv.FormatInt(r.ContentLength, 10) {
		return false
	}
	media, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
	media = strings.ToLower(strings.TrimSpace(media))
	switch {
	case media == "application/json" || strings.HasPrefix(media, "application/") &&
		len(media) > len("application/+json") && strings.HasSuffix(media, "+json"):
		body, err := capture(r)
		if err != nil || int64(len(body)) != r.ContentLength {
			return false
		}
		for {
			i := bytes.IndexByte(body, '\\')
			if i < 0 {
				break
			}
			_, size := layoutEscape(body[i:])
			if extraEscape != "" && bytes.HasPrefix(body[i:], []byte(extraEscape)) {
				size = len(extraEscape)
			}
			if size == 0 {
				return false
			}
			body = body[i+size:]
		}
	default:
		return media == "application/x-www-form-urlencoded" || media == "multipart/form-data" ||
			media == "application/xml" || media == "text/xml"
	}
	return true
}

// Ordinary XML inspection marks the envelope private and incomplete.
// Only one plain chain of elements with exactly one verified text node
// can prove equivalence of the envelope and its text. A separate, narrower
// check is required for a CRS finding on the original XML bytes.
func documentXML(r *http.Request, match string) (string, bool) {
	if r == nil || r.Body == nil || r.ContentLength <= 0 || r.ContentLength > 8192 {
		return "", false
	}
	ct, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
	if !strings.EqualFold(ct, "application/xml") && !strings.EqualFold(ct, "text/xml") {
		return "", false
	}
	body, err := capture(r)
	if err != nil || int64(len(body)) != r.ContentLength {
		return "", false
	}
	raw := string(body)
	path, text := xmlDocumentText(raw)
	return text, path != "" && (match == raw || match == text || match == decode(raw))
}

// Limit references to XML comparisons and quotes produced by
// encoding/xml. Double quotes require a canonical numeric display.
// No other numeric reference, double encoding, declaration or CDATA.
func xmlDocumentText(raw string) (path, value string) {
	if len(raw) > 8192 {
		return "", ""
	}
	quoted := false
	for rest := raw; ; {
		_, tail, ok := strings.Cut(rest, "&")
		if !ok {
			break
		}
		switch {
		case strings.HasPrefix(tail, "lt;"), strings.HasPrefix(tail, "gt;"):
			rest = tail[3:]
		case strings.HasPrefix(tail, "#39;"):
			rest = tail[4:]
		case strings.HasPrefix(tail, "#34;"):
			quoted = true
			rest = tail[4:]
		default:
			return "", ""
		}
	}
	// Element names are checked as ASCII by matchDocument. Full-width
	// prose punctuation is checked in both forms by reviewDocument.
	path, value = parseXMLText(raw)
	if quoted {
		var canonical bytes.Buffer
		if path == "" || !numericParagraph(value) || xml.EscapeText(&canonical, []byte(value)) != nil ||
			!strings.Contains(raw, ">"+canonical.String()+"<") {
			return "", ""
		}
	}
	return path, value
}

// An automatic review must account for the actual offending value, not
// just find a plausible example elsewhere in the request. Check every
// detector with no rule exceptions and a stricter threshold. The review
// can only veto an existing decision, never add a new one.
func reviewDocument(r *http.Request, id, value string, crs documentTarget, bindings []model.SemanticEditor, prior *scan) bool {
	if value == "" || len(value) > 4096 || !documentEnvelope(r, id == "sem-ssti" && strings.Contains(value, "\"")) ||
		sensitiveText(value) || decode(value) != value || unescapeUnits(value) != value ||
		stripZeroWidth(value) != value || utf7Syntax(value) != value {
		return false
	}
	d := documentProof{value: value}
	switch id {
	case "sem-sqli-select", "sem-sqli-case", "sem-sqli-subquery":
		if foldWide(value) != value {
			return false
		}
		d.kind = reportKind(value)
		if !d.kind.explains(id) {
			return false
		}
	case "sem-ssti":
		if !displayEvidence(value, crs.key != "") {
			return false
		}
		if folded := foldWide(value); folded != value && !displayEvidence(folded, crs.key != "") {
			return false
		}
		d.kind = displayDocument
	default:
		return false
	}
	scope := editorScope{document: &d}
	s := scan{cfg: model.DefaultSemanticConfig()}
	s.cfg.Threshold = 1
	s.protocol(r)
	var status extractStatus
	// A single canonical body hit (score < 95) never short-circuits the
	// ordinary scan. If all checks ran with no exceptions, only the strict
	// field binding and envelope validation need to be replayed. Re-extract
	// from the same captured bytes; never reuse evidence across requests.
	// CRS review, alternate views, duplicates, or any additional finding
	// still require a full scan.
	if prior != nil && prior.signals == 1 && prior.onBody && prior.except == nil &&
		prior.cfg.SQLi && prior.cfg.XSS && prior.cfg.CmdI && prior.best.Score < 95 &&
		prior.best.MatchedPayload == value && prior.best.RuleID == id {
		// The original inspection completed, and documentEnvelope excludes
		// query arguments. Reuse only the already checked non-body fields.
		binder := fieldInspector{editor: &scope, visit: func(f field) {
			if f.canonical && f.editor == d.kind && f.Value == value {
				s.explained = true
			}
		}}
		binder.complete = true
		status = binder.inspectBody(r, true, 0)
	} else {
		status = s.inspectFields(r, true, true, &scope)
	}
	if !status.complete || status.tooManyArgs || scope.invalid || d.path == "" || !s.explained || s.best.Score != 0 {
		return false
	}
	if crs.key != "" && !crs.matches(r, &d) {
		return false
	}
	if len(bindings) == 0 {
		return true
	}
	// The presence of explicit declarations narrows review to their
	// exact scope. They cannot grant permission to clear an extra CRS rule.
	for _, e := range bindings {
		if e.Method == r.Method && e.Path == r.URL.Path && e.Source == d.source && e.Field == d.path && e.Language == "sql" && e.Valid() {
			return true
		}
	}
	return false
}

// An XML rule's wildcard is not a field name. Require its independently
// recovered path and the semantic decoder's path to agree. Reconstruct
// the exact nested tags and the original wire form of the text. Reject
// extra whitespace, alternative references and line-ending normalization.
type documentTarget struct {
	key string
	xml bool
}

func (t documentTarget) matches(r *http.Request, d *documentProof) bool {
	switch d.source {
	case "json":
		return !t.xml && t.key == "json"+strings.ReplaceAll(d.path, "/", ".")
	case "form", "multipart":
		return !t.xml && t.key == d.path
	case "xml":
		if !t.xml || t.key != d.path || r.Header.Get("Content-Type") != "application/xml" {
			return false
		}
		body, err := capture(r)
		if err != nil || int64(len(body)) != r.ContentLength {
			return false
		}
		for name := range strings.SplitSeq(strings.TrimPrefix(d.path, "/"), "/") {
			var ok bool
			if body, ok = bytes.CutPrefix(body, []byte("<"+name+">")); !ok {
				return false
			}
			if body, ok = bytes.CutSuffix(body, []byte("</"+name+">")); !ok {
				return false
			}
		}
		if bytes.IndexByte(body, '&') < 0 {
			return bytes.Equal(body, []byte(d.value))
		}
		var escaped bytes.Buffer
		return xml.EscapeText(&escaped, []byte(d.value)) == nil && bytes.Equal(body, escaped.Bytes())
	}
	return false
}

// VerifyCorazaDocument checks a unique original ARGS_POST value.
func (a *Adapter) VerifyCorazaDocument(site model.Site, r *http.Request, key, value string) bool {
	return a.verifyDocument(site, r, documentTarget{key: key}, value)
}

// VerifyCorazaXMLDocument requires separate XML evidence. Never treat
// an ARGS match as proof of an XML node, or vice versa.
func (a *Adapter) VerifyCorazaXMLDocument(site model.Site, r *http.Request, path, value string) bool {
	return a.verifyDocument(site, r, documentTarget{key: path, xml: true}, value)
}

func (a *Adapter) verifyDocument(site model.Site, r *http.Request, target documentTarget, value string) bool {
	return target.key != "" && a.documentChecksEnabled(site) &&
		model.ValidateSemanticEditors(site.SemanticEditors) == nil &&
		reviewDocument(r, "sem-sqli-select", value, target, site.SemanticEditors, nil)
}

func (a *Adapter) documentChecksEnabled(site model.Site) bool {
	c := a.Config()
	return c.Enabled && c.VerifyCorazaFP && c.Mode == "block" && c.SQLi && c.XSS && c.CmdI &&
		site.Engines.Semantic && site.Engines.Coraza && (site.Mode == "" || site.Mode == "protect")
}
