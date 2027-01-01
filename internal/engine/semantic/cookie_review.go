package semantic

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

func uniqueWireCookie(r *http.Request, key, raw string) bool {
	if len(r.Header.Values("Cookie")) != 1 {
		return false
	}
	seen := make(map[string]bool)
	found := false
	for pair := range strings.SplitSeq(r.Header.Get("Cookie"), ";") {
		name, value, ok := strings.Cut(strings.TrimLeft(pair, " "), "=")
		fold := strings.ToLower(name)
		if !ok || name == "" || !simpleKey.MatchString(name) || seen[fold] || strings.ContainsAny(value, " \t\r\n\x00\"\\,") {
			return false
		}
		seen[fold] = true
		if name == key {
			found = value == raw
		}
	}
	return found
}

// Require a complete one-field object. The only string is the exact CRS
// capture, containing an empty object or a list of unsigned decimal IDs.
// No escaped text, extra fields, whitespace removal or second interpretation.
var preferenceObject = regexp.MustCompile(`^\{"([a-zA-Z][a-zA-Z0-9_-]{0,63})":("(\{\}|\[[0-9,]*\])")\}$`)

func preferenceCookie(r *http.Request, key, raw, match string) bool {
	if r.Method != http.MethodGet || r.Host == "" || r.URL.Path != "/" || r.URL.RawQuery != "" || r.URL.ForceQuery ||
		r.ContentLength != 0 || r.Body != nil && r.Body != http.NoBody ||
		len(r.Header.Values("Content-Type")) != 0 || len(r.Header.Values("Content-Length")) != 0 ||
		len(r.Header.Values("X-HTTP-Method-Override")) != 0 || len(r.Header.Values("X-Method-Override")) != 0 ||
		len(r.Header.Values("X-HTTP-Method")) != 0 || !documentName(key) || !uniqueWireCookie(r, key, raw) {
		return false
	}
	value, err := url.QueryUnescape(raw)
	if err != nil || url.QueryEscape(value) != raw {
		return false
	}
	parts := preferenceObject.FindStringSubmatch(value)
	return parts != nil && documentName(parts[1]) && parts[2] == match && json.Valid([]byte(parts[3]))
}
