package semantic

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/corazawaf/libinjection-go"
	"golang.org/x/text/unicode/norm"

	"mogate/internal/model"
)

// VerifyJSONNames is only called after Coraza proves an isolated projection
// artifact in parameter names. No mutation or exemption is applied to values.
func (a *Adapter) VerifyJSONNames(site model.Site, r *http.Request, args map[string]string) bool {
	if !a.documentChecksEnabled(site) || len(site.SemanticEditors) != 0 || !documentEnvelope(r, true) {
		return false
	}
	media, _, err := bodyMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(args) == 0 || len(args) > 128 {
		return false
	}
	body, err := capture(r)
	if err != nil || int64(len(body)) != r.ContentLength || !utf8.Valid(body) || bytes.Contains(body, []byte("/*")) {
		return false
	}
	s := scan{cfg: model.DefaultSemanticConfig()}
	s.protocol(r)
	// Ordinary detection can allow relative links and other ambiguous
	// syntax. Require stronger evidence to overturn a blocking verdict,
	// including on decoded and embedded views of the same field.
	clean := true
	inspect := s.fieldVisitor(false)
	visit := func(f field) {
		if f.Location == "json" && (suspicious(f.Value) || strings.Contains(f.Value, "/*")) {
			clean = false
			return
		}
		inspect(f)
	}
	review := jsonNameReview{inner: fieldInspector{visit: visit}}
	if !review.document(bytes.NewReader(body), args, 0) || !clean || s.signals != 0 {
		return false
	}
	status := extractWithStatus(r, visit, true)
	return clean && s.best.Score == 0 && s.signals == 0 && !status.bodyMalformed && !status.bodyCompressed &&
		!status.bodyTooLarge && !status.bodyReadErr && !status.tooManyArgs
}

// Share work and nesting limits across the outer document and any JSON
// strings. Only the outer document has a Coraza argument map to consume.
type jsonNameReview struct {
	nodes int
	inner fieldInspector
	// Structured documents use the same exhaustive wire-to-ARGS binding, but their
	// string leaves require a separate grammar and cannot embed JSON.
	checkString func(path, value string) bool
}

func (r *jsonNameReview) document(src io.Reader, args map[string]string, depth int) bool {
	d := json.NewDecoder(src)
	d.UseNumber()
	seen := make(map[string]bool)
	bind := func(path, value string) bool {
		if args == nil {
			return true
		}
		want, ok := args[path]
		if !ok || want != value {
			return false
		}
		delete(args, path)
		return true
	}
	var walk func(string, string, int, bool) bool
	walk = func(path, name string, level int, objectMember bool) bool {
		r.nodes++
		if r.nodes > 193 || level > 12 || len(path) > 512 {
			return false
		}
		// Include intermediate containers and array indices in alias checks.
		fold := strings.ToUpper(path)
		if seen[fold] {
			return false
		}
		seen[fold] = true
		tok, err := d.Token()
		if err != nil {
			return false
		}
		open, container := tok.(json.Delim)
		if !container {
			if level == depth {
				return false
			}
			switch v := tok.(type) {
			case string:
				if r.checkString != nil {
					return bind(path, v) && r.checkString(path, v)
				}
				if !bind(path, v) || !r.stringValue(v, level, args == nil) {
					return false
				}
				if args == nil {
					r.inner.add("json", name, v)
				}
				return true
			case json.Number:
				return bind(path, v.String())
			case bool:
				return bind(path, strconv.FormatBool(v))
			case nil:
				return bind(path, "")
			default:
				return false
			}
		}

		object := open == '{'
		count := 0
		for d.More() {
			part, childName := strconv.Itoa(count), name
			if object {
				t, err := d.Token()
				key, ok := t.(string)
				if err != nil || !ok || !simpleJSONName(key) || r.checkString != nil && !programKey(key) {
					return false
				}
				part, childName = key, key
				if args == nil && r.checkString == nil {
					r.inner.jsonChild(field{}, key)
				}
			}
			if !walk(path+"."+part, childName, level+1, object) {
				return false
			}
			count++
		}
		end, err := d.Token()
		if err != nil || (object && end != json.Delim('}')) || (!object && end != json.Delim(']')) {
			return false
		}
		// Coraza emits a length for nonempty arrays. Empty containers
		// produce an empty leaf only when they are object properties.
		if count == 0 {
			return !objectMember || bind(path, "")
		}
		return object || bind(path, strconv.Itoa(count))
	}
	if !walk("json", "", depth, false) || len(args) != 0 {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}

func (r *jsonNameReview) stringValue(v string, level int, embedded bool) bool {
	if strings.ContainsRune(v, utf8.RuneError) {
		return false
	}
	if hit, _ := libinjection.IsSQLi(v); hit {
		return false
	}
	// Escaped quotes are evidence of structure only after a second complete
	// parse. Never treat an opaque quoted fragment as trusted metadata.
	text := strings.TrimSpace(v)
	if strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") {
		return !embedded && r.document(strings.NewReader(v), nil, level+1)
	}
	return !strings.ContainsRune(v, '"') && strings.IndexFunc(v, unicode.IsControl) < 0
}

func simpleJSONName(key string) bool {
	if key == "" || len(key) > 384 || !norm.NFKC.IsNormalString(key) || strings.Contains(key, "..") ||
		strings.Contains(key, "--") || strings.Contains(key, "//") {
		return false
	}
	base := false
	for _, r := range key {
		switch {
		case r > 0xffff || unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector):
			return false
		case unicode.IsLetter(r):
			base = r > unicode.MaxASCII
		case unicode.IsDigit(r) || strings.ContainsRune("_./-", r):
			base = false
		case base && unicode.In(r, unicode.Mn, unicode.Mc):
			// A mark must be attached to a non-ASCII letter.
		default:
			return false
		}
	}
	hit, _ := libinjection.IsSQLi(key)
	return !hit
}
