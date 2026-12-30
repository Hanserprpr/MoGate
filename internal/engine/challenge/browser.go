package challenge

import (
	_ "embed"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"mogate/internal/model"
)

const (
	BrowserPath  = "/__mogate_challenge/browser.js"
	PromptPath   = "/__mogate_challenge/prompt"
	TicketHeader = "X-MoGate-Challenge"
)

//go:embed browser.js
var browserJS string

//go:embed work.js
var workJS string

var script = strings.Replace(browserJS, "/*work*/", workJS, 1)

func ServeBrowser(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	h.Set("Cache-Control", "private, max-age=300")
	h.Set("Content-Type", "text/javascript; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(script)))
	if r.Method == http.MethodGet {
		w.Write([]byte(script))
	}
}

// A prompt ticket is only issued before forwarding. It cannot be used as a
// pass, and the prompt never receives a business URL, headers or request body.
func Ticket(site model.Site, ip, method string) string {
	return sign("prompt", site, ip, strconv.FormatInt(time.Now().Unix(), 10)+"."+strings.ToUpper(method)+"."+randomID())
}

func ServePrompt(w http.ResponseWriter, r *http.Request, site model.Site, ip string) {
	h := w.Header()
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost {
		h.Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tickets := r.Header.Values(TicketHeader)
	if source := r.Header.Get("Sec-Fetch-Site"); (source != "" && source != "same-origin") || len(tickets) != 1 || !valid(tickets[0], "prompt", site, ip, tokenLifetime) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if Passed(r, site, ip) {
		// A concurrent request (possibly in another tab) already verified.
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if site.BotChallenge.Mode == "captcha" {
		answer, err := captchaAnswer()
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"token": captchaToken(site, ip, answer, time.Now()), "digits": captchaPath(answer), "noise": captchaNoise()})
		return
	}
	d, _ := parameters(site)
	json.NewEncoder(w).Encode(map[string]any{"token": workToken(site, ip), "difficulty": d})
}
