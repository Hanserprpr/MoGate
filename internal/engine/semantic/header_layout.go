package semantic

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	"mogate/internal/model"
)

// A lone percent-encoded LF is reviewable only inside a complete known
// layout. Never accept raw controls, CR, header names or multiple decodings.
func foldedHeader(r *http.Request, name, raw string) bool {
	if len(raw) > 4096 || len(r.Header.Values(name)) != 1 || r.Header.Get(name) != raw ||
		r.Header.Get("Sec-Fetch-Site") != "same-origin" || strings.ContainsAny(raw, "\r\n\x00") ||
		r.Method != "GET" && r.Method != "POST" && r.Method != "HEAD" {
		return false
	}
	decoded, err := url.PathUnescape(raw)
	if err != nil || !strings.Contains(decoded, "\n") || strings.ContainsAny(decoded, "\r\x00%") {
		return false
	}
	switch strings.ToLower(name) {
	case "cookie":
		found := false
		for pair := range strings.SplitSeq(raw, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(pair), "=")
			if !ok || !simpleKey.MatchString(k) {
				return false
			}
			v, err = url.PathUnescape(v)
			if err != nil || strings.ContainsAny(v, ";\r\x00") {
				return false
			}
			if !strings.Contains(v, "\n") {
				continue
			}
			if found || !wrappedBase64(v) {
				return false
			}
			found = true
		}
		return found
	case "referer":
		u, err := url.Parse(raw)
		if err != nil || u.User != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, r.Host) || u.Fragment != "" || !route.MatchString(u.Path) {
			return false
		}
		q, err := url.ParseQuery(u.RawQuery)
		if err != nil || len(q) != 1 {
			return false
		}
		for k, vs := range q {
			if !documentName(k) || len(vs) != 1 {
				return false
			}
			lines := strings.Split(vs[0], "\n")
			if len(lines) < 2 || len(lines) > 8 {
				return false
			}
			for _, line := range lines {
				if !sentenceChars.MatchString(line) || len(sentenceWord.FindAllString(line, 2)) != 2 {
					return false
				}
			}
			return true
		}
	}
	return false
}

func wrappedBase64(v string) bool {
	lines := strings.Split(strings.TrimSuffix(v, "\n"), "\n")
	width := len(lines[0])
	if len(lines) < 2 || width != 60 && width != 64 && width != 76 {
		return false
	}
	for i, line := range lines {
		if len(line) == 0 || len(line) > width || i < len(lines)-1 && len(line) != width {
			return false
		}
	}
	b, err := base64.StdEncoding.Strict().DecodeString(strings.Join(lines, ""))
	if err != nil || !utf8.Valid(b) || !printableText(string(b)) || !sentenceChars.Match(b) {
		return false
	}
	s := scan{cfg: model.DefaultSemanticConfig()}
	s.inspect(string(b))
	return s.signals == 0
}

var headerLine = regexp.MustCompile("(?i)[\\r\\n][ \\t]*(?:[a-z0-9-]{1,64}[ \\t]*:|HTTP/[0-9]|[\\r\\n])")
