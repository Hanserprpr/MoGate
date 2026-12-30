package proxy

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"mogate/internal/model"
)

const bodyLimit = 16 << 10

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.Clone(s[:n])
}

var secretName = regexp.MustCompile("(?i)x[-_]origin[-_]verify|authorization|cookie|token|password|passwd|passphrase|secret|api[-_]?key|session|credential|csrf|signature|\\b(auth|pwd|key)\\b")

func safeURI(u *url.URL) string {
	if u.RawQuery == "" {
		return clip(u.RequestURI(), 8192)
	}
	// Keep ordering and escaping intact for forensic inspection.
	parts := strings.Split(clip(u.RawQuery, 8192), "&")
	for i, pair := range parts {
		key, _, ok := strings.Cut(pair, "=")
		decoded, err := url.QueryUnescape(key)
		if ok && (err != nil || secretName.MatchString(decoded)) {
			parts[i] = key + "=[redacted]"
		}
	}
	return clip(u.EscapedPath()+"?"+strings.Join(parts, "&"), 8192)
}

type replay struct {
	io.Reader
	io.Closer
}

// snapshot only runs after a hit. Replay the unmodified prefix for observe
// mode, leaving the rest of the client upload streamed by ReverseProxy.
func snapshot(r *http.Request, e *model.AttackEvent, forward bool) error {
	e.URI = safeURI(r.URL)
	e.Headers = map[string]string{"Host": e.Host}
	keys := make([]string, 0, len(r.Header))
	for key := range r.Header {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	var raw strings.Builder
	raw.WriteString(e.Method + " " + e.URI + " " + r.Proto + "\r\nHost: " + e.Host + "\r\n")
	remaining := 8192
	for _, key := range keys {
		if len(key) > 512 || len(e.Headers) >= 96 {
			continue
		}
		value := "[redacted]"
		if !secretName.MatchString(key) && !strings.EqualFold(key, "Referer") {
			value = clip(strings.Join(r.Header[key], ", "), 2048)
		}
		remaining -= len(key) + len(value) + 4
		if remaining < 0 {
			break
		}
		e.Headers[key] = value
		raw.WriteString(key + ": " + value + "\r\n")
	}
	e.UserAgent = e.Headers["User-Agent"]
	raw.WriteString("\r\n")
	var err error
	if r.Body != nil && r.Body != http.NoBody {
		var b []byte
		b, err = io.ReadAll(io.LimitReader(r.Body, bodyLimit))
		if forward {
			r.Body = replay{io.MultiReader(bytes.NewReader(b), r.Body), r.Body}
		}
		e.RequestBody = string(b)
		// Avoid copying credentials, multipart uploads or opaque binary data
		// to logs. Redact the entire body on a hit, including truncated JSON.
		decoded, _ := url.QueryUnescape(e.RequestBody)
		if !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 ||
			strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/") ||
			secretName.Match(b) || (decoded != e.RequestBody && secretName.MatchString(decoded)) {
			e.RequestBody = "[redacted]"
		}
		raw.WriteString(e.RequestBody)
	}
	e.RawRequest = raw.String()
	if len(e.RequestBody) > 0 {
		// Retain just one copy while queued for batch persistence.
		e.RequestBody = e.RawRequest[len(e.RawRequest)-len(e.RequestBody):]
	}
	return err
}
