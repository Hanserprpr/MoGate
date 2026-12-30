package semantic

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"unicode"

	"github.com/corazawaf/libinjection-go"

	"golang.org/x/text/unicode/norm"

	"mogate/internal/model"
)

// VerifyJSONNames is only called after Coraza proves an isolated projection
// artifact in parameter names. No mutation or exemption is applied to values.
func (a *Adapter) VerifyJSONNames(site model.Site, r *http.Request, names []string) bool {
	if !a.documentChecksEnabled(site) || len(site.SemanticEditors) != 0 || !documentEnvelope(r, false) {
		return false
	}
	body, err := capture(r)
	if err != nil || int64(len(body)) != r.ContentLength || bytes.IndexByte(body, '\\') >= 0 || bytes.Contains(body, []byte("/*")) || !bindNames(body, names) {
		return false
	}
	s := scan{cfg: model.DefaultSemanticConfig()}
	s.protocol(r)
	status := s.inspectFields(r, false, true, nil)
	return s.best.Score == 0 && s.signals == 0 && !status.bodyMalformed && !status.bodyCompressed &&
		!status.bodyTooLarge && !status.bodyReadErr && !status.tooManyArgs
}

// Reparse bounded object trees independently. Reject duplicate, case-folded or
// flattened path aliases even when the two parsers would retain the same value.
func bindNames(body []byte, names []string) bool {
	if len(names) == 0 || len(names) > 128 {
		return false
	}
	want := map[string]bool{}
	for _, k := range names {
		want[k] = true
	}
	if len(want) != len(names) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	seen := map[string]bool{}
	var walk func(string, int) bool
	walk = func(path string, depth int) bool {
		tok, err := d.Token()
		if err != nil || depth > 12 || len(path) > 512 {
			return false
		}
		if tok != json.Delim('{') {
			if _, delim := tok.(json.Delim); delim || !want[path] || depth == 0 || tok == nil {
				return false
			}
			if value, ok := tok.(string); ok {
				if hit, _ := libinjection.IsSQLi(value); hit {
					return false
				}
			}
			delete(want, path)
			return true
		}
		// Coraza records an empty object as a leaf with an empty value.
		if !d.More() {
			if !want[path] {
				return false
			}
			delete(want, path)
		}
		for d.More() {
			t, err := d.Token()
			key, ok := t.(string)
			if err != nil || !ok || len(seen) >= 192 || !simpleJSONName(key) {
				return false
			}
			child := path + "." + key
			fold := strings.ToUpper(child)
			if seen[fold] {
				return false
			}
			seen[fold] = true
			if !walk(child, depth+1) {
				return false
			}
		}
		end, err := d.Token()
		return err == nil && end == json.Delim('}')
	}
	if !walk("json", 0) || len(want) != 0 {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}

func simpleJSONName(key string) bool {
	if key == "" || len(key) > 384 || !norm.NFKC.IsNormalString(key) || strings.Contains(key, "..") ||
		strings.Contains(key, "--") || strings.Contains(key, "//") {
		return false
	}
	for _, r := range key {
		if r > 0xffff || !(unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("_./-", r)) {
			return false
		}
	}
	hit, _ := libinjection.IsSQLi(key)
	return !hit
}
