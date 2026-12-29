package proxy

import (
	"bytes"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"

	"mogate/internal/engine/waitingroom"
)

const (
	presenceTag         = `<script defer src="` + waitingroom.PresenceScriptPath + `"></script>`
	presencePrefixLimit = 64 << 10
)

func noTransform(h http.Header) bool {
	return strings.Contains(strings.ToLower(strings.Join(h.Values("Cache-Control"), ",")), "no-transform")
}

// Admission refreshes a visitor-specific pass, even on a 304 or an error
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

func presenceHTML(h http.Header) bool {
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
		if !presenceAllowed(policy) {
			return false
		}
	}
	return true
}

// Require both the external script and the same-origin heartbeat to work.
// Never supply a nonce or change a site's CSP. Unknown source lists fail closed.
func presenceAllowed(value string) bool {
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
		for _, chain := range [][]string{{"script-src-elem", "script-src", "default-src"}, {"connect-src", "default-src"}} {
			for _, name := range chain {
				args, ok := sources[name]
				if !ok {
					continue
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

func canInsertPresence(resp *http.Response, s *requestState) bool {
	if resp.StatusCode != http.StatusOK || resp.Body == nil || resp.ContentLength == 0 || len(resp.Trailer) != 0 ||
		s.blocked || !presenceHTML(resp.Header) {
		return false
	}
	if s.policy != nil {
		if rules := s.policy.ResponseHeaders; len(rules) != 0 {
			final := resp.Header.Clone()
			if s.headers(final, nil, rules) != nil || !presenceHTML(final) {
				return false
			}
		}
	}
	return true
}

func (s *requestState) unbuffered() bool {
	return s.policy != nil && s.policy.Proxy.Buffering == "off"
}

// Dynamic HTML protection already has the complete, validated UTF-8 document.
// Reuse that buffer on immediate-flush routes without reading any extra bytes
// from an origin stream or opting excluded paths into buffering.
func presenceInProtectedHTML(resp *http.Response, payload []byte) []byte {
	if resp.Request == nil || len(payload) > protectLimit-len(presenceTag) {
		return payload
	}
	s, _ := resp.Request.Context().Value(requestKey{}).(*requestState)
	if s == nil || !s.presence || !s.unbuffered() || !canInsertPresence(resp, s) {
		return payload
	}
	offset, err := presencePosition(bytes.NewReader(payload))
	if err != nil || offset < 0 {
		return payload
	}
	return slices.Insert(payload, offset, []byte(presenceTag)...)
}

func insertPresence(resp *http.Response, s *requestState, encryptHTML bool) error {
	if s.unbuffered() || !canInsertPresence(resp, s) {
		return nil
	}

	encoding := strings.TrimSpace(strings.Join(resp.Header.Values("Content-Encoding"), ","))
	// Don't grow a document beyond the dynamic protection input limit and
	// accidentally expose plaintext. Measure chunked bodies if needed.
	const maxEncrypted = protectLimit - len(presenceTag)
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
		offset, err := presencePosition(bytes.NewReader(payload))
		if err != nil || offset < 0 || !utf8.Valid(payload) {
			return err
		}
		replacePayload(resp, string(payload[:offset])+presenceTag+string(payload[offset:]))
		return nil
	}

	// Only hold the prefix. Replay any tokenizer lookahead verbatim, then
	// continue streaming from the original body with its original closer.
	body := resp.Body
	var prefix bytes.Buffer
	offset, err := presencePosition(io.TeeReader(body, &prefix))
	if err != nil {
		return err
	}
	data := prefix.Bytes()
	if offset < 0 || !utf8.Valid(data[:offset]) {
		resp.Body = replay{io.MultiReader(bytes.NewReader(data), body), body}
		return nil
	}
	resp.Body = replay{io.MultiReader(bytes.NewReader(data[:offset]), strings.NewReader(presenceTag), bytes.NewReader(data[offset:]), body), body}
	if resp.ContentLength >= 0 {
		resp.ContentLength += int64(len(presenceTag))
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
func presencePosition(src io.Reader) (int, error) {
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
				return start, nil
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			token := z.Token()
			switch token.Data {
			case "body":
				return offset, nil
			case "base", "meta", "script":
				var equiv, content string
				for _, attr := range token.Attr {
					switch attr.Key {
					case "src":
						if token.Data == "script" && attr.Val == waitingroom.PresenceScriptPath {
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
				if token.Data == "meta" && strings.EqualFold(equiv, "Content-Security-Policy") && !presenceAllowed(content) {
					return -1, nil
				}
			}
		}
	}
}
