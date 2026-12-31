package semantic

import (
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var (
	pollPath    = regexp.MustCompile(`^/message-bus/[A-Za-z0-9_-]{8,128}/poll$`)
	pollChannel = regexp.MustCompile(`^/[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*$`)
)

// The connector has proved a single Cookie value match on the site bound
// to the Discourse preset. Check the original wire representation again.
// Neither a cookie name nor the apparent format authenticates a session.
func pollSession(r *http.Request, key, raw, match string) bool {
	if key != "_forum_session" || len(raw) > 4096 || !pollPath.MatchString(r.URL.Path) ||
		r.URL.RawQuery != "dlp=t" || r.Host == "" || r.Body == nil || r.ContentLength <= 0 || r.ContentLength > documentBytes ||
		len(r.Header.Values("Cookie")) != 1 || len(r.Header.Values("Content-Type")) != 1 ||
		len(r.Header.Values("Content-Length")) != 1 || r.Header.Get("Content-Length") != strconv.FormatInt(r.ContentLength, 10) ||
		len(r.Header.Values("Origin")) != 1 || !strings.EqualFold(r.Header.Get("Origin"), "https://"+r.Host) ||
		len(r.Header.Values("Sec-Fetch-Site")) != 1 || r.Header.Get("Sec-Fetch-Site") != "same-origin" ||
		len(r.Header.Values("Sec-Fetch-Mode")) != 1 || r.Header.Get("Sec-Fetch-Mode") != "cors" ||
		len(r.Header.Values("X-HTTP-Method-Override")) != 0 || len(r.Header.Values("X-Method-Override")) != 0 {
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
	if !found || !sessionEnvelope(raw, match) {
		return false
	}
	body, err := capture(r)
	if err != nil || int64(len(body)) != r.ContentLength {
		return false
	}
	// A poll carries channel offsets, never arbitrary form content.
	channels := make(map[string]bool)
	for pair := range strings.SplitSeq(string(body), "&") {
		name, offset, ok := strings.Cut(pair, "=")
		name = strings.ReplaceAll(name, "%2F", "/")
		fold := strings.ToLower(name)
		if !ok || len(name) > 256 || channels[fold] || len(channels) >= 512 ||
			!pollChannel.MatchString(name) && name != "__seq" {
			return false
		}
		n, err := strconv.ParseInt(offset, 10, 64)
		if err != nil || strconv.FormatInt(n, 10) != offset {
			return false
		}
		channels[fold] = true
	}
	return len(channels) > 1 || !channels["__seq"]
}

// Only a short, internal directory marker in the binary part of a
// canonical three-part envelope qualifies. Reject ordinary paths and text.
func sessionEnvelope(raw, match string) bool {
	if !strings.EqualFold(match, "/tmp/") && !strings.EqualFold(match, "/sys/") {
		return false
	}
	value, err := url.QueryUnescape(raw)
	if err != nil || url.QueryEscape(value) != raw || strings.ContainsAny(value, "\r\n") {
		return false
	}
	parts := strings.SplitN(value, "--", 4)
	if len(parts) != 3 {
		return false
	}
	pos := strings.Index(parts[0], match)
	if pos < 16 || len(parts[0])-pos-len(match) < 16 {
		return false
	}
	payload, err := strictStd64.DecodeString(parts[0])
	if err != nil || len(payload) < 64 || !diverseBinary(payload) {
		return false
	}
	iv, err := strictStd64.DecodeString(parts[1])
	if err != nil || len(iv) != 12 {
		return false
	}
	tag, err := strictStd64.DecodeString(parts[2])
	return err == nil && len(tag) == 16
}
