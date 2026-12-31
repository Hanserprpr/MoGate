package semantic

import (
	"net/http"
	"net/url"
	"strings"
	"unicode"

	"golang.org/x/net/http/httpguts"
)

// protocol covers request metadata when CRS is disabled. RequestURI preserves
// the wire representation even when a proxy has rewritten URL.Path.
func (s *scan) protocol(r *http.Request) {
	target, query, _ := strings.Cut(r.RequestURI, "?")
	s.protocolPath(target)
	if r.URL != nil {
		if raw := r.URL.RawPath; raw != "" && raw != target {
			s.protocolPath(raw)
		}
		if path := r.URL.Path; path != target && path != r.URL.RawPath {
			s.protocolPath(path)
		}
		if raw := r.URL.RawQuery; raw != query {
			s.protocolQuery(raw)
		}
	}
	s.protocolQuery(query)
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
	default:
		s.hit("Protocol", "sem-proto-method", "Disallowed HTTP method", r.Method, 90)
	}
	if strings.ContainsAny(r.Host, "@/\\<>'\"") || strings.IndexFunc(r.Host, func(c rune) bool { return unicode.IsSpace(c) || unicode.IsControl(c) }) >= 0 {
		s.hit("Protocol", "sem-proto-host", "Invalid Host authority", r.Host, 90)
	}
	for name, values := range r.Header {
		if !httpguts.ValidHeaderFieldName(name) {
			s.hit("Protocol", "sem-proto-header", "Invalid HTTP header name", name, 95)
		}
		contentType := strings.EqualFold(name, "Content-Type")
		for _, value := range values {
			if strings.Contains(value, "%") && headerLine.MatchString(decode(value)) {
				s.hit("CRLF", "sem-proto-header", "Encoded header line in HTTP field", "[redacted]", 95)
			}
			if !httpguts.ValidHeaderFieldValue(value) {
				s.hit("Protocol", "sem-proto-header", "Invalid HTTP header value", name, 95)
			}
			if contentType && value != "" {
				media, _, err := bodyMediaType(value)
				if err != nil || !strings.Contains(media, "/") || strings.ContainsAny(value, "<>'\r\n\x00") || strings.Contains(value, "${") || strings.Contains(value, "{{") {
					s.hit("Protocol", "sem-proto-content-type", "Invalid or suspicious Content-Type", value, 90)
				}
			}
		}
	}
}

func (s *scan) protocolQuery(query string) {
	if !strings.Contains(query, "%00") && !strings.Contains(query, "\x00") {
		return
	}
	for pair := range strings.SplitSeq(query, "&") {
		key, value, _ := strings.Cut(pair, "=")
		for _, raw := range [2]string{key, value} {
			if strings.Contains(raw, "%00") {
				// Leave UTF-16 text to the extractor's decoded AST views.
				if v, err := url.QueryUnescape(raw); err == nil {
					if _, ok := utf16Text(v); ok {
						continue
					}
				}
			} else if !strings.Contains(raw, "\x00") {
				continue
			}
			s.hit("Protocol", "sem-proto-null", "NUL in request query", raw, 95)
			return
		}
	}
}

func (s *scan) protocolPath(raw string) {
	path := raw
	for depth := 0; ; depth++ {
		for i := 0; i < len(path); i++ {
			if path[i] < 0x20 || path[i] == 0x7f {
				s.hit("Protocol", "sem-proto-null", "Control byte in request path", raw, 95)
				return
			}
		}
		if strings.Contains(path, "..") || strings.HasPrefix(path, "//") || depth == 2 && strings.Contains(path, ".") {
			normalized := strings.ReplaceAll(path, "\\", "/")
			for segment := range strings.SplitSeq(normalized, "/") {
				if segment == ".." || strings.HasPrefix(segment, "..;") || depth == 2 && segment == "." {
					s.hit("Protocol", "sem-proto-path", "Suspicious dot segment in request path", raw, 92)
					break
				}
			}
			if strings.HasPrefix(normalized, "//") && redirectEvasion("//"+strings.TrimLeft(normalized, "/")) {
				s.hit("Protocol", "sem-proto-path", "Authority in request path", raw, 92)
			}
		}
		if depth == 2 || !strings.Contains(path, "%") {
			return
		}
		next, err := url.PathUnescape(path)
		if err != nil {
			return
		}
		path = next
	}
}
