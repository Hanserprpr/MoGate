// Package discourse constructs a second inspection view of a single, unambiguous
// Discourse Markdown field. It never alters the request sent to the application.
package discourse

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var edit = regexp.MustCompile(`^/posts/[1-9][0-9]{0,18}$`)
var language = regexp.MustCompile(`^[a-zA-Z0-9_+#.-]{0,32}$`)

// Only standalone, balanced triple fences with a simple optional language.
// Ambiguous delimiters and unclosed drafts keep the original verdict.
func prose(s string) (string, bool) {
	var out strings.Builder
	fence := ""
	found := false
	for line := range strings.SplitAfterSeq(s, "\n") {
		text := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		if strings.ContainsRune(text, '\r') {
			return "", false
		}
		trimmed := strings.TrimSpace(text)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			if trimmed != text {
				return "", false
			}
			if fence == "" {
				fence = text[:3]
				if !language.MatchString(text[3:]) {
					return "", false
				}
				out.WriteString("code\n")
			} else if text == fence {
				found = true
				fence = ""
			} else {
				return "", false
			}
		} else if fence == "" {
			out.WriteString(line)
		}
	}
	return out.String(), found && fence == ""
}

type View struct {
	Request  *http.Request
	Key      string // Coraza ARGS_POST key
	Original string
}

func Review(r *http.Request, body []byte) *View {
	if r == nil || r.URL == nil || r.URL.RawPath != "" || r.URL.Opaque != "" || r.URL.RequestURI() != r.URL.Path ||
		r.RequestURI != "" && r.RequestURI != r.URL.Path || len(body) == 0 || len(body) > 256<<10 || int64(len(body)) != r.ContentLength ||
		len(r.Header.Values("X-HTTP-Method-Override")) != 0 || len(r.Header.Values("X-Method-Override")) != 0 ||
		len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 ||
		len(r.TransferEncoding) != 0 || len(r.Header.Values("Transfer-Encoding")) != 0 || len(r.Trailer) != 0 ||
		len(r.Header.Values("Content-Length")) > 1 || r.Header.Get("Content-Length") != "" && r.Header.Get("Content-Length") != strconv.Itoa(len(body)) ||
		!utf8.Valid(body) || bytes.IndexByte(body, 0) >= 0 {
		return nil
	}
	path := strings.TrimSuffix(r.URL.Path, ".json")
	field := "raw"
	switch {
	case r.Method == "POST" && path == "/posts":
	case r.Method == "PUT" && edit.MatchString(path):
		field = "post.raw"
	case r.Method == "POST" && path == "/drafts":
		field = "data"
	default:
		return nil
	}
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || len(params) > 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "utf-8")) {
		return nil
	}
	var data []byte
	var original, key string
	switch media {
	case "application/json":
		key = "json." + field
		data, original = replaceJSON(body, field)
	case "application/x-www-form-urlencoded":
		key = field
		if key == "post.raw" {
			key = "post[raw]"
		}
		data, original = replaceForm(body, key)
	}
	if data == nil || len(data) > 256<<10 {
		return nil
	}
	check := r.Clone(r.Context())
	check.Body = io.NopCloser(bytes.NewReader(data))
	check.GetBody = nil
	check.ContentLength = int64(len(data))
	check.Header.Set("Content-Length", strconv.Itoa(len(data)))
	return &View{check, key, original}
}

func replacement(field, value string) (string, bool) {
	if field == "data" { // Discourse serializes the draft as a JSON string.
		b, _ := replaceJSON([]byte(value), "reply")
		return string(b), b != nil
	}
	return prose(value)
}

// Preserve the exact encoding and order of all unrelated parameters.
func replaceForm(body []byte, key string) ([]byte, string) {
	args, err := url.ParseQuery(string(body))
	if err != nil || len(args[key]) != 1 {
		return nil, ""
	}
	for k, values := range args {
		if strings.EqualFold(k, "_method") || k == "" || strings.ContainsRune(k, 0) || !utf8.ValidString(k) || len(values) > 1 && !strings.HasSuffix(k, "[]") {
			return nil, ""
		}
		if k != key && (strings.EqualFold(k, key) || strings.HasPrefix(k, key+"[") || key == "post[raw]" && (k == "post" || k == "post.raw")) {
			return nil, ""
		}
	}
	value := args[key][0]
	if !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
		return nil, ""
	}
	masked, ok := replacement(key, value)
	if !ok {
		return nil, ""
	}
	for offset := 0; offset < len(body); {
		pair, _, _ := bytes.Cut(body[offset:], []byte("&"))
		name, _, _ := bytes.Cut(pair, []byte("="))
		if k, _ := url.QueryUnescape(string(name)); k == key {
			return splice(body, offset+len(name)+1, offset+len(pair), []byte(url.QueryEscape(masked))), value
		}
		offset += len(pair) + 1
	}
	return nil, ""
}

func splice(b []byte, start, end int, part []byte) []byte {
	return append(append(b[:start:start], part...), b[end:]...)
}

// Walk only the object chain that owns the field. Reject duplicates and
// dotted aliases at each level. Do not re-serialize sibling values.
func replaceJSON(body []byte, field string) ([]byte, string) {
	if !json.Valid(body) || !utf8.Valid(body) {
		return nil, ""
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if first, _ := dec.Token(); first != json.Delim('{') {
		return nil, ""
	}
	name, child, _ := strings.Cut(field, ".")
	seen := map[string]bool{}
	var out []byte
	var original string
	for dec.More() {
		t, err := dec.Token()
		k, ok := t.(string)
		if err != nil || !ok || strings.EqualFold(k, "_method") || k == "" || strings.ContainsAny(k, ".[]\x00") || seen[k] || strings.EqualFold(k, name) && k != name {
			return nil, ""
		}
		seen[k] = true
		var val json.RawMessage
		if dec.Decode(&val) != nil {
			return nil, ""
		}
		if k != name {
			continue
		}
		var part []byte
		if child != "" {
			part, original = replaceJSON(val, child)
			if part == nil {
				return nil, ""
			}
		} else {
			if json.Unmarshal(val, &original) != nil || strings.ContainsAny(original, "\x00\uFFFD") {
				return nil, ""
			}
			masked, ok := replacement(field, original)
			if !ok {
				return nil, ""
			}
			part, _ = json.Marshal(masked)
		}
		end := int(dec.InputOffset())
		out = splice(body, end-len(val), end, part)
	}
	return out, original
}
