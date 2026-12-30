package challenge

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestBrowserPromptTicket(t *testing.T) {
	const ip = "192.0.2.10"
	site := model.Site{ID: "forum", BotChallenge: model.BotChallengeConfig{Mode: "pow", Difficulty: 12}}
	ticket := Ticket(site, ip, "post")
	if !strings.Contains(ticket, ".POST.") {
		t.Fatal("missing original method")
	}
	query := func(s model.Site, addr, method, source, value string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, PromptPath, nil)
		r.Header.Set(TicketHeader, value)
		r.Header.Set("Sec-Fetch-Site", source)
		w := httptest.NewRecorder()
		ServePrompt(w, r, s, addr)
		if w.Code != want || len(w.Result().Cookies()) != 0 || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
			t.Fatalf("unexpected prompt response %d, want %d", w.Code, want)
		}
		return w
	}
	query(site, ip, "GET", "same-origin", ticket, 405)
	query(site, ip, "POST", "cross-site", ticket, 403)
	query(site, "192.0.2.11", "POST", "same-origin", ticket, 403)
	query(site, ip, "POST", "same-origin", strings.Replace(ticket, "POST", "GET", 1), 403)
	query(site, ip, "POST", "same-origin", sign("prompt", site, ip, strconv.FormatInt(time.Now().Unix()-700, 10)+".GET.example"), 403)
	query(site, ip, "POST", "same-origin", workToken(site, ip), 403)
	other := site
	other.ID = "another"
	query(other, ip, "POST", "same-origin", ticket, 403)
	w := query(site, ip, "POST", "same-origin", ticket, 200)
	var task struct {
		Token, Digits string
		Difficulty    int
	}
	if json.Unmarshal(w.Body.Bytes(), &task) != nil || task.Difficulty != 12 || !valid(task.Token, "work", site, ip, tokenLifetime) {
		t.Fatal("invalid work prompt")
	}
	site.BotChallenge.Mode = "captcha"
	query(site, ip, "POST", "same-origin", ticket, 403)
	w = query(site, ip, "POST", "same-origin", Ticket(site, ip, "GET"), 200)
	if json.Unmarshal(w.Body.Bytes(), &task) != nil || task.Digits == "" || task.Token == "" || strings.Contains(w.Body.String(), "answer") {
		t.Fatal("bad captcha prompt")
	}
}

func TestBrowserScript(t *testing.T) {
	for method, want := range map[string]int{"GET": 200, "HEAD": 200, "POST": 405} {
		w := httptest.NewRecorder()
		ServeBrowser(w, httptest.NewRequest(method, BrowserPath, nil))
		if w.Code != want || w.Header().Get("Cross-Origin-Resource-Policy") != "same-origin" || (w.Body.Len() > 0) != (method == http.MethodGet) {
			t.Fatal(method, w.Code)
		}
		if method == "GET" {
			for _, part := range []string{VerifyPath, CaptchaVerifyPath, PromptPath, TicketHeader, "function solveWork("} {
				if !strings.Contains(w.Body.String(), part) {
					t.Errorf("missing %s", part)
				}
			}
		}
	}
}
