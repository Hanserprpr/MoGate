package semantic

import (
	"encoding/xml"
	"io"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"mogate/internal/model"
)

type editorKind uint8

const (
	noEditor editorKind = iota
	sqlEditor
	templateEditor
	reportDocument
	displayDocument
	labelReport
	pagedReport
)

// Only an exact, positive parse can explain these structural matches.
// Other evidence (including other SQL findings on this value) remains active.
func (k editorKind) explains(id string) bool {
	switch k {
	case sqlEditor:
		return id == "sem-sqli-select" || id == "sem-sqli-subquery" || id == "sem-sqli-relation" || id == "sem-sqli-case"
	case reportDocument:
		return id == "sem-sqli-select"
	case labelReport:
		return id == "sem-sqli-select" || id == "sem-sqli-case"
	case pagedReport:
		return id == "sem-sqli-select" || id == "sem-sqli-subquery"
	case templateEditor, displayDocument:
		return id == "sem-ssti"
	}
	return false
}

const editorEnvelopeLimit = 64 << 10

// All state belongs to one extraction. Never carry permission over to a
// decoded alternative, a parameter name, a sibling or a different source.
type editorScope struct {
	rules    []model.SemanticEditor
	document *documentProof
	seen     uint32
	invalid  bool
	source   string
	jsonPath [17]string
	xmlKind  editorKind
}

func requestEditors(r *http.Request, rules []model.SemanticEditor) *editorScope {
	if len(rules) == 0 || len(rules) > model.MaxSemanticEditors || r == nil || r.URL == nil ||
		r.URL.RawPath != "" || r.URL.Opaque != "" || r.URL.Path == "" || r.URL.EscapedPath() != r.URL.Path ||
		r.RequestURI != "" && r.RequestURI != r.URL.RequestURI() ||
		r.ContentLength > editorEnvelopeLimit || len(r.URL.RawQuery) > editorEnvelopeLimit || strings.Contains(r.URL.RawQuery, ";") ||
		len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Content-Type")) > 1 {
		return nil
	}
	var scope *editorScope
	for _, rule := range rules {
		if rule.Method == r.Method && rule.Path == r.URL.Path {
			if !rule.Valid() {
				return nil
			}
			if scope == nil {
				scope = &editorScope{}
			}
			scope.rules = append(scope.rules, rule)
		}
	}
	return scope
}

// mime.ParseMediaType merges some repeated/extended parameters. A
// successful parse alone does not establish unambiguous editor input.
func editorMedia(raw, media string, opts map[string]string) bool {
	if strings.Contains(raw, "*") || strings.Count(raw, ";") != len(opts) {
		return false
	}
	if media == "multipart/form-data" {
		return len(opts) == 1 && opts["boundary"] != ""
	}
	return len(opts) == 0 || len(opts) == 1 && strings.EqualFold(opts["charset"], "utf-8")
}

func (e *editorScope) hasSource(source string) bool {
	if e.document != nil {
		return source == "json" || source == "xml"
	}
	for _, rule := range e.rules {
		if rule.Source == source {
			return true
		}
	}
	return false
}

// This runs before extra URL/entity decoding. Accept the transport's own
// unescaping only. A second interpretation always keeps ordinary detection.
func (e *editorScope) match(source, key, value string) editorKind {
	if e.invalid {
		return noEditor
	}
	if e.document != nil {
		return e.matchDocument(source, key, value)
	}
	if key == "" {
		return noEditor
	}
	kind := noEditor
	matched := false
	for i, rule := range e.rules {
		if rule.Source != source || !strings.EqualFold(rule.Field, key) {
			continue
		}
		bit := uint32(1) << i
		if matched || e.seen&bit != 0 || key != rule.Field {
			e.invalid = true
			return noEditor
		}
		matched = true
		e.seen |= bit
		if len(value) > 4096 || !utf8.ValidString(value) || decode(value) != value ||
			stripZeroWidth(value) != value || foldWide(value) != value || utf7Syntax(value) != value || unescapeUnits(value) != value {
			continue
		}
		switch rule.Language {
		case "sql":
			if safeSQLEditorValue(value) {
				kind = sqlEditor
			}
		case "template":
			if safeTemplateEditorValue(value) {
				kind = templateEditor
			}
		}
	}
	return kind
}

func (s *fieldInspector) jsonBinding(canonical bool) *editorScope {
	if s.editor != nil && s.editor.source == "json" && !s.editor.invalid && canonical {
		return s.editor
	}
	return nil
}

// Bind a simple absolute path, including numeric array indices. Both
// JSON readers share this logic. A repeated ancestor invalidates the
// whole proof, even if the second value is null or an empty container.
func (e *editorScope) jsonStep(depth, index int, key string, seen map[string]bool) {
	if e.invalid {
		return
	}
	// An inferred document must have a unique, reversible mapping to a
	// request argument. Array indices and dotted keys could alias a path.
	if e.document != nil && (seen == nil || depth >= documentDepth || !documentName(key) || !e.document.addField()) {
		e.invalid = true
		return
	}
	if seen == nil {
		key = strconv.Itoa(index)
	} else {
		folded := strings.ToLower(key)
		if seen[folded] {
			e.invalid = true
			return
		}
		seen[folded] = true
	}
	if depth >= len(e.jsonPath)-1 || len(key) == 0 || strings.Contains(key, "/") || len(e.jsonPath[depth])+1+len(key) > 128 {
		e.invalid = true
		return
	}
	e.jsonPath[depth+1] = e.jsonPath[depth] + "/" + key
}

func (e *editorScope) bindXML(raw string) editorKind {
	if !e.hasSource("xml") {
		return noEditor
	}
	read := singleXMLText
	if e.document != nil {
		read = xmlDocumentText
	}
	path, value := read(raw)
	if path == "" {
		return noEditor
	}
	return e.match("xml", path, value)
}

// XML is also inspected as a whole envelope. Only a single chain of plain
// elements around one text value can explain both views. Mixed content,
// attributes, namespaces, declarations and additional nodes stay untrusted.
func singleXMLText(raw string) (path, value string) {
	if len(raw) > 8192 || foldWide(raw) != raw {
		return "", ""
	}
	return parseXMLText(raw)
}

func parseXMLText(raw string) (path, value string) {
	if len(raw) > 8192 || strings.Contains(raw, "<!") ||
		strings.Contains(raw, "<?") || stripZeroWidth(raw) != raw {
		return "", ""
	}
	d := xml.NewDecoder(strings.NewReader(raw))
	depth := 0
	closed := false
	for {
		tok, err := d.Token()
		if err == io.EOF && depth == 0 && closed && value != "" {
			return path, value
		}
		if err != nil {
			return "", ""
		}
		switch x := tok.(type) {
		case xml.StartElement:
			if closed || value != "" || len(x.Attr) != 0 || x.Name.Space != "" || depth >= 16 {
				return "", ""
			}
			depth++
			path += "/" + x.Name.Local
			if len(path) > 128 {
				return "", ""
			}
		case xml.CharData:
			// Match the text inspector without treating Unicode spaces as
			// XML layout outside the one document node.
			text := strings.Trim(string(x), " \t\r\n")
			if strings.TrimSpace(text) != text {
				return "", ""
			}
			if text != "" {
				if closed || depth == 0 || value != "" {
					return "", ""
				}
				value = text
			}
		case xml.EndElement:
			if value == "" {
				return "", ""
			}
			closed = true
			depth--
		default:
			return "", ""
		}
	}
}
