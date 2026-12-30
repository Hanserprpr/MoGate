package proxy

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"mogate/internal/engine/challenge"
	"mogate/internal/engine/waitingroom"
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
		{"strict-room-alone", strict, "no-store", page, false, true, true},
		{"strict-combined", strict, "private, no-store", page, true, true, true},
		{"strict-room-cacheable", strict, "public", page, false, true, false},
		{"strict-room-connect", strict + "; connect-src 'none'", "no-store", page, false, true, false},
		{"strict-room-no-base", "script-src 'nonce-" + nonce + "' 'strict-dynamic'", "no-store", page, false, true, false},
		{"strict-room-ambiguous", strict + " 'nonce-AnotherNonce12345'", "no-store", page, false, true, false},
		{"strict-room-elem", strict + "; script-src-elem 'none'", "no-store", page, true, true, false},
		{"strict-room-elem-case", strict + "; script-src-elem 'nonce-" + strings.ToLower(nonce) + "'", "no-store", page, true, true, false},
		{"strict-room-meta", strict, "no-store", strings.Replace(page, "</head>", `<meta http-equiv="Content-Security-Policy" content="script-src 'none'"></head>`, 1), false, true, false},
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
			attr := ""
			if strings.Contains(tc.csp, "'nonce-") {
				attr = ` nonce="` + nonce + `"`
			}
			want := tc.html
			if tc.prompt {
				tag := `<script` + attr + ` src="` + challenge.BrowserPath + `"></script>`
				want = strings.Replace(want, "<script", tag+"<script", 1)
			}
			if tc.presence {
				tag := `<script defer` + attr + ` src="` + waitingroom.PresenceScriptPath + `"></script>`
				before := "</head>"
				if tc.prompt {
					before = `<script src="/app.js">`
				}
				want = strings.Replace(want, before, tag+before, 1)
			}
			if got != want {
				t.Fatal(got)
			}
		})
	}
}
