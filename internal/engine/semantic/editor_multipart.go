package semantic

import (
	"bytes"
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	editorBoundary    = regexp.MustCompile(`^[A-Za-z0-9'()+_,./:=?-]{1,70}$`)
	editorDisposition = regexp.MustCompile(`^(?i:content-disposition):[ \t]*(?i:form-data)[ \t]*;[ \t]*(?i:name)[ \t]*=[ \t]*(?:"[A-Za-z0-9_.-]+"|[A-Za-z0-9_.-]+)[ \t]*$`)
	editorPartType    = regexp.MustCompile(`(?i)^content-type:[ \t]*text/plain([ \t]*;[ \t]*charset[ \t]*=[ \t]*("utf-8"|utf-8))?[ \t]*$`)
)

// Gate editor binding on canonical framing and plain text parts. Check the
// original headers before NextPart can hide transfer encodings. The regular
// MIME reader still parses all parts, even when this check declines a form.
func unambiguousMultipart(data []byte, boundary string) bool {
	if len(data) > editorEnvelopeLimit || !editorBoundary.MatchString(boundary) ||
		!utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return false
	}
	delimiter := []byte("\r\n--" + boundary)
	rest, ok := bytes.CutPrefix(data, delimiter[2:])
	if !ok {
		return false
	}
	seen := make(map[string]bool)
	for bytes.HasPrefix(rest, []byte("\r\n")) {
		raw, next, ok := bytes.Cut(rest[2:], delimiter)
		if !ok {
			return false
		}
		headers, value, ok := bytes.Cut(raw, []byte("\r\n\r\n"))
		// Don't admit an apparent separator at the start of the value or
		// after a bare newline. Readers can disagree on where these parts end.
		if !ok || bytes.HasPrefix(value, delimiter[2:]) || bytes.Contains(value, delimiter[1:]) {
			return false
		}
		name := editorPartName(headers)
		if name == "" || seen[name] {
			return false
		}
		seen[name] = true
		rest = next
	}
	return len(seen) > 0 && (bytes.Equal(rest, []byte("--")) || bytes.Equal(rest, []byte("--\r\n")))
}

// Exactly one disposition and an optional text/plain header, in either order.
// Repeated headers or parameters, continuations, file names, extended syntax
// and content encodings all retain ordinary detection.
func editorPartName(headers []byte) string {
	if len(headers) > 1024 {
		return ""
	}
	for _, b := range headers {
		if b >= utf8.RuneSelf {
			return ""
		}
	}
	disposition, other, two := bytes.Cut(headers, []byte("\r\n"))
	if two {
		if editorPartType.Match(disposition) {
			disposition = other
		} else if !editorPartType.Match(other) {
			return ""
		}
	}
	if !editorDisposition.Match(disposition) {
		return ""
	}
	_, name, _ := bytes.Cut(disposition, []byte("="))
	name = bytes.Trim(name, " \t\"")
	if len(name) > 128 {
		return ""
	}
	return strings.ToLower(string(name))
}
