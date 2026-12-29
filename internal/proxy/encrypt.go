package proxy

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"mogate/internal/model"
)

const protectLimit = 2 << 20

type Preview struct {
	OriginalBytes  int    `json:"original_bytes"`
	EncryptedBytes int    `json:"encrypted_bytes"`
	KeyFingerprint string `json:"key_fingerprint"`
	EncryptedHTML  string `json:"encrypted_html"`
}

func EncryptPreview(sample string, encryptHTML, antiDebug bool) (Preview, error) {
	if len(sample) > protectLimit || !utf8.ValidString(sample) {
		return Preview{}, errors.New("sample_html must be UTF-8 and at most 2 MiB")
	}
	p := Preview{OriginalBytes: len(sample), EncryptedHTML: sample}
	if encryptHTML {
		p.EncryptedHTML, p.KeyFingerprint = wrapPayload([]byte(sample), true, antiDebug)
	}
	p.EncryptedBytes = len(p.EncryptedHTML)
	return p, nil
}

// wrapPayload consumes a private buffer. The key travels with the loader:
// this hides plaintext from static readers, not from a browser running the code.
func wrapPayload(payload []byte, html, antiDebug bool) (string, string) {
	var key [16]byte
	rand.Read(key[:])
	digest := sha256.Sum256(key[:])
	suffix := hex.EncodeToString(digest[:5])
	for i := range payload {
		payload[i] ^= key[i%len(key)]
	}
	var out strings.Builder
	out.Grow(base64.StdEncoding.EncodedLen(len(payload)) + 768)
	if html {
		out.WriteString(`<!doctype html><html><head><meta charset="utf-8"></head><body><script>`)
	}
	out.WriteString(`;(()=>{`)
	if antiDebug {
		out.WriteString(`if(typeof window!=="undefined"&&(window.outerWidth-window.innerWidth>180||window.outerHeight-window.innerHeight>180))console.warn("MoGate: developer tools may be open");`)
	}
	fmt.Fprintf(&out, `const k%[1]s=atob("%[2]s"),b%[1]s=atob("`, suffix, base64.StdEncoding.EncodeToString(key[:]))
	enc := base64.NewEncoder(base64.StdEncoding, &out)
	enc.Write(payload)
	enc.Close()
	// Substitute only in the fixed script, never in the encoded input.
	loader := `"),a@=new Uint8Array(b@.length);for(let i@=0;i@<a@.length;i@++)a@[i@]=b@.charCodeAt(i@)^k@.charCodeAt(i@%16);const d@=new TextDecoder().decode(a@);`
	if html {
		loader += `document.open();document.write(d@);document.close();})();</script></body></html>`
	} else {
		loader += `new Function(d@)();})();`
	}
	out.WriteString(strings.ReplaceAll(loader, "@", suffix))
	return out.String(), suffix[:8]
}

// Never weaken an origin's script policy to make an inline loader execute.
func restrictsLoader(h http.Header) bool {
	for _, policy := range h.Values("Content-Security-Policy") {
		for directive := range strings.FieldsFuncSeq(policy, func(r rune) bool { return r == ';' || r == ',' }) {
			fields := strings.Fields(directive)
			if len(fields) == 0 {
				continue
			}
			switch strings.ToLower(fields[0]) {
			case "default-src", "script-src", "script-src-elem", "sandbox", "require-trusted-types-for":
				return true
			}
		}
	}
	return false
}

func protectResponse(resp *http.Response, site model.Site, originalPath string) error {
	h := resp.Header
	h.Del("X-MoGate-Dynamic-Protect")
	cfg := site.DynamicEncrypt
	if !cfg.Enabled || site.Mode == "bypass" || resp.StatusCode != http.StatusOK ||
		resp.Body == nil || resp.ContentLength > protectLimit ||
		(resp.Request != nil && resp.Request.Method == http.MethodHead) || h.Get("Content-Range") != "" {
		return nil
	}
	for _, prefix := range cfg.ExcludePaths {
		if prefix != "" && strings.HasPrefix(originalPath, prefix) {
			return nil
		}
	}
	media, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil {
		return nil
	}
	switch strings.ToLower(params["charset"]) {
	case "", "utf-8", "utf8":
	default:
		return nil
	}
	html := media == "text/html"
	js := media == "application/javascript" || media == "text/javascript"
	if !(html && cfg.EncryptHTML || js && cfg.EncryptJS) || (html && restrictsLoader(h)) {
		return nil
	}
	payload, err := readBoundedPayload(resp)
	if err != nil || len(payload) == 0 || !utf8.Valid(payload) {
		return err
	}
	if html {
		payload = presenceInProtectedHTML(resp, payload)
	}
	wrapped, _ := wrapPayload(payload, html, cfg.AntiDebug)
	replacePayload(resp, wrapped)
	h.Set("X-MoGate-Dynamic-Protect", "1")
	return nil
}

func replacePayload(resp *http.Response, wrapped string) {
	h := resp.Header
	resp.Body.Close()
	resp.Body = io.NopCloser(strings.NewReader(wrapped))
	resp.ContentLength = int64(len(wrapped))
	resp.TransferEncoding = nil
	for _, key := range []string{"Content-Encoding", "ETag", "Last-Modified", "Accept-Ranges", "Content-MD5", "Digest", "Content-Digest", "Repr-Digest"} {
		h.Del(key)
		resp.Trailer.Del(key)
	}
	h.Set("Content-Length", strconv.Itoa(len(wrapped)))
	h.Set("Cache-Control", "no-store, private")
}
