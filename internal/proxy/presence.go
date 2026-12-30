package proxy

import (
	"bytes"
	"io"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"

	"mogate/internal/engine/challenge"
	"mogate/internal/engine/waitingroom"
)

const (
	promptTag           = `<script src="` + challenge.BrowserPath + `"></script>`
	presenceTag         = `<script defer src="` + waitingroom.PresenceScriptPath + `"></script>`
	presencePrefixLimit = 64 << 10
)

func noTransform(h http.Header) bool {
	return strings.Contains(strings.ToLower(strings.Join(h.Values("Cache-Control"), ",")), "no-transform")
}

// Admission can issue a visitor-specific pass, even on a 304 or an error
// from the origin. Apply this after all upstream and custom header rules.
func privateRoomHeaders(h http.Header) {
	value := "private, no-store"
	if noTransform(h) {
		value += ", no-transform"
	}
	h.Set("Cache-Control", value)
	for _, name := range []string{"Expires", "Surrogate-Control", "CDN-Cache-Control", "Cloudflare-CDN-Cache-Control", "X-Accel-Expires"} {
		h.Del(name)
	}
}

func presenceNavigation(r *http.Request) bool {
	h := r.Header
	return h.Get("Range") == "" && h.Get("If-Range") == "" && h.Get("Upgrade") == "" &&
		h.Get("HX-Request") == "" && h.Get("Turbo-Frame") == "" && !noTransform(h)
}

func browserHTML(h http.Header, nonce string) bool {
	if len(h.Values("Content-Type")) != 1 || h.Get("Content-Range") != "" || h.Get("Content-Disposition") != "" ||
		strings.EqualFold(h.Get("X-Accel-Buffering"), "no") || noTransform(h) {
		return false
	}
	media, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil || media != "text/html" {
		return false
	}
	switch strings.ToLower(params["charset"]) {
	case "", "utf-8", "utf8":
	default:
		return false
	}
	for _, policy := range h.Values("Content-Security-Policy") {
		if !browserAllowed(policy, nonce) {
			return false
		}
	}
	return true
}

// Only reuse an existing response nonce for the fixed gateway script on
// non-storable pages with a restricted base. Never change the site's CSP.
var nonceSource = regexp.MustCompile(`^'nonce-([a-zA-Z0-9+/_-]{16,128}={0,2})'$`)

func promptNonce(h http.Header) string {
	policies := h.Values("Content-Security-Policy")
	if len(policies) != 1 || strings.Contains(policies[0], ",") {
		return ""
	}
	noStore := false
	for v := range strings.SplitSeq(strings.Join(h.Values("Cache-Control"), ","), ",") {
		if strings.EqualFold(strings.TrimSpace(v), "no-store") {
			noStore = true
		}
	}
	if !noStore {
		return ""
	}
	var nonce string
	base := false
	for rule := range strings.SplitSeq(policies[0], ";") {
		f := strings.Fields(rule)
		if len(f) < 2 {
			continue
		}
		switch strings.ToLower(f[0]) {
		case "base-uri":
			if len(f) != 2 || f[1] != "'none'" && f[1] != "'self'" {
				return ""
			}
			base = true
		case "script-src":
			for _, v := range f[1:] {
				if m := nonceSource.FindStringSubmatch(v); m != nil {
					if nonce != "" {
						return ""
					}
					nonce = m[1]
				}
			}
		}
	}
	if !base {
		return ""
	}
	return nonce
}

// Unknown source lists fail closed. The waiting-room script still requires
// ordinary self permission, independently of the challenge helper.
func browserAllowed(value, nonce string) bool {
	for policy := range strings.SplitSeq(strings.ToLower(value), ",") {
		sources := make(map[string][]string)
		for rule := range strings.SplitSeq(policy, ";") {
			fields := strings.Fields(rule)
			if len(fields) == 0 {
				continue
			}
			name, args := fields[0], fields[1:]
			if name == "sandbox" && (!slices.Contains(args, "allow-scripts") || !slices.Contains(args, "allow-same-origin")) {
				return false
			}
			if _, found := sources[name]; !found {
				sources[name] = args
			}
		}
		for i, chain := range [][]string{{"script-src-elem", "script-src", "default-src"}, {"connect-src", "default-src"}} {
			for _, name := range chain {
				args, ok := sources[name]
				if !ok {
					continue
				}
				if i == 0 && nonce != "" && slices.Contains(args, "'nonce-"+strings.ToLower(nonce)+"'") {
					break
				}
				if slices.Contains(args, "'strict-dynamic'") || !(slices.Contains(args, "'self'") || slices.Contains(args, "*")) {
					return false
				}
				break
			}
		}
	}
	return true
}

func (s *requestState) browserTags(resp *http.Response) string {
	nonce := ""
	if s.prompt {
		nonce = promptNonce(resp.Header)
	}
	if resp.StatusCode != http.StatusOK || resp.Body == nil || resp.ContentLength == 0 || len(resp.Trailer) != 0 ||
		s.blocked || !browserHTML(resp.Header, nonce) {
		return ""
	}
	allowPresence := s.presence && (nonce == "" || browserHTML(resp.Header, ""))
	if s.policy != nil {
		if rules := s.policy.ResponseHeaders; len(rules) != 0 {
			final := resp.Header.Clone()
			if s.headers(final, nil, rules) != nil || !browserHTML(final, nonce) || nonce != "" && nonce != promptNonce(final) {
				return ""
			}
			allowPresence = allowPresence && (nonce == "" || browserHTML(final, ""))
		}
	}
	if nonce != "" {
		tags := `<script nonce="` + nonce + `" src="` + challenge.BrowserPath + `"></script>`
		if allowPresence {
			tags += presenceTag
		}
		return tags
	}
	if !s.prompt {
		return presenceTag
	}
	if s.presence {
		return promptTag + presenceTag
	}
	return promptTag
}

func (s *requestState) unbuffered() bool {
	return s.policy != nil && s.policy.Proxy.Buffering == "off"
}

// Dynamic HTML protection already has the complete, validated UTF-8 document.
// Reuse that buffer on immediate-flush routes without reading any extra bytes
// from an origin stream or opting excluded paths into buffering.
func presenceInProtectedHTML(resp *http.Response, payload []byte) []byte {
	if resp.Request == nil {
		return payload
	}
	s, _ := resp.Request.Context().Value(requestKey{}).(*requestState)
	if s == nil || (!s.presence && !s.prompt) || !s.unbuffered() {
		return payload
	}
	tags := s.browserTags(resp)
	if tags == "" {
		return payload
	}
	if len(payload) > protectLimit-len(tags) {
		return payload
	}
	offset, err := browserPosition(bytes.NewReader(payload), s.prompt)
	if err != nil || offset < 0 {
		return payload
	}
	return slices.Insert(payload, offset, []byte(tags)...)
}

func insertPresence(resp *http.Response, s *requestState, encryptHTML bool) error {
	if s.unbuffered() {
		return nil
	}

	encoding := strings.TrimSpace(strings.Join(resp.Header.Values("Content-Encoding"), ","))
	// Don't grow a document beyond the dynamic protection input limit and
	// accidentally expose plaintext. Measure chunked bodies if needed.
	tags := s.browserTags(resp)
	if tags == "" {
		return nil
	}
	maxEncrypted := protectLimit - len(tags)
	if encryptHTML && resp.ContentLength > int64(maxEncrypted) {
		return nil
	}
	if encoding != "" && !strings.EqualFold(encoding, "identity") || encryptHTML && resp.ContentLength < 0 {
		// Keep the exact original wire bytes on malformed, unsupported or
		// oversized compressed responses. Both wire and decoded size are capped.
		payload, err := readBoundedPayload(resp)
		if err != nil || len(payload) == 0 || encryptHTML && len(payload) > maxEncrypted {
			return err
		}
		offset, err := browserPosition(bytes.NewReader(payload), s.prompt)
		if err != nil || offset < 0 || !utf8.Valid(payload) {
			return err
		}
		replacePayload(resp, string(payload[:offset])+tags+string(payload[offset:]))
		return nil
	}

	// Only hold the prefix. Replay any tokenizer lookahead verbatim, then
	// continue streaming from the original body with its original closer.
	body := resp.Body
	var prefix bytes.Buffer
	offset, err := browserPosition(io.TeeReader(body, &prefix), s.prompt)
	if err != nil {
		return err
	}
	data := prefix.Bytes()
	if offset < 0 || !utf8.Valid(data[:offset]) {
		resp.Body = replay{io.MultiReader(bytes.NewReader(data), body), body}
		return nil
	}
	resp.Body = replay{io.MultiReader(bytes.NewReader(data[:offset]), strings.NewReader(tags), bytes.NewReader(data[offset:]), body), body}
	if resp.ContentLength >= 0 {
		resp.ContentLength += int64(len(tags))
		resp.Header.Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	} else {
		resp.Header.Del("Content-Length")
	}
	for _, name := range []string{"ETag", "Last-Modified", "Accept-Ranges", "Content-MD5", "Digest", "Content-Digest", "Repr-Digest"} {
		resp.Header.Del(name)
	}
	return nil
}

// Use token boundaries, not a substring search: comments and inline scripts
// often contain literal </head> text. Leave fragments and long heads intact.
func browserPosition(src io.Reader, prompt bool) (int, error) {
	// Install before the application captures fetch/XHR. Still scan the rest
	// of the head for a restrictive CSP, foreign base or duplicate tag.
	firstScript := -1
	z := html.NewTokenizer(io.LimitReader(src, presencePrefixLimit))
	offset := 0
	for {
		kind := z.Next()
		start := offset
		offset += len(z.Raw())
		switch kind {
		case html.ErrorToken:
			if err := z.Err(); err != io.EOF {
				return -1, err
			}
			return -1, nil
		case html.EndTagToken:
			if name, _ := z.TagName(); string(name) == "head" {
				if firstScript >= 0 {
					return firstScript, nil
				}
				return start, nil
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			token := z.Token()
			switch token.Data {
			case "body":
				if firstScript >= 0 {
					return firstScript, nil
				}
				return offset, nil
			case "base", "meta", "script":
				if prompt && token.Data == "script" && firstScript < 0 {
					firstScript = start
				}
				var equiv, content string
				for _, attr := range token.Attr {
					switch attr.Key {
					case "src":
						if token.Data == "script" && (attr.Val == waitingroom.PresenceScriptPath || attr.Val == challenge.BrowserPath) {
							return -1, nil
						}
					case "href":
						// An absolute-path URL still follows a foreign <base>.
						base := strings.TrimSpace(attr.Val)
						if token.Data == "base" && (strings.HasPrefix(base, "//") || strings.ContainsAny(base, ":\\\t\r\n")) {
							return -1, nil
						}
					case "http-equiv":
						equiv = attr.Val
					case "content":
						content = attr.Val
					}
				}
				if token.Data == "meta" && strings.EqualFold(equiv, "Content-Security-Policy") && !browserAllowed(content, "") {
					return -1, nil
				}
			}
		}
	}
}
