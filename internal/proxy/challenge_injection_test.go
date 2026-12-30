package proxy

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"mogate/internal/engine/challenge"
)

func TestChallengeScriptPolicy(t *testing.T) {
	const nonce = "aBcd1234aBcd1234"
	const strict = "base-uri 'self'; script-src 'nonce-" + nonce + "' 'strict-dynamic'"
	const page = `<!doctype html><html><head><script src="/app.js"></script></head><body></body></html>`
	for _, tc := range []struct {
		name, csp, cache, html   string
		prompt, presence, inject bool
	}{
		{"strict", strict, "no-store", page, true, false, true},
		{"combined", "script-src 'self'", "", page, true, true, true},
		{"nonce-with-self", "base-uri 'self'; script-src 'nonce-" + nonce + "' 'self'", "no-store", page, true, true, true},
		{"strict-room-alone", strict, "no-store", page, false, true, false},
		{"cacheable", strict, "public", page, true, false, false},
		{"foreign-base", strict, "no-store", strings.Replace(page, "</head>", `<base href="https://example.org/"></head>`, 1), true, false, false},
		{"connect", strict + "; connect-src 'none'", "no-store", page, true, false, false},
		{"unrestricted-base", "script-src 'nonce-" + nonce + "' 'strict-dynamic'", "no-store", page, true, false, false},
		{"none", "script-src 'none'", "no-store", page, true, false, false},
		{"unchanged", strict, "no-transform, no-store", page, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := make(http.Header)
			h.Set("Content-Security-Policy", tc.csp)
			h.Set("Cache-Control", tc.cache)
			h.Set("Content-Type", "text/html")
			resp := &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader(tc.html)), ContentLength: int64(len(tc.html))}
			if err := insertPresence(resp, &requestState{prompt: tc.prompt, presence: tc.presence}, false); err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			got := string(body)
			if h.Get("Content-Security-Policy") != tc.csp || int64(len(body)) != resp.ContentLength {
				t.Fatal("response metadata changed")
			}
			if !tc.inject {
				if got != tc.html {
					t.Fatal("unexpected injection", got)
				}
				return
			}
			if strings.Count(got, challenge.BrowserPath) != 1 || strings.Index(got, challenge.BrowserPath) > strings.Index(got, "/app.js") || strings.Contains(got, presenceTag) != tc.presence || (tc.csp == strict && !strings.Contains(got, `nonce="`+nonce+`"`)) {
				t.Fatal(got)
			}
		})
	}
}
