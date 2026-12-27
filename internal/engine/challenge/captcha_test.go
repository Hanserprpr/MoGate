package challenge

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestCaptchaRenderAndVerify(t *testing.T) {
	const ip, answer = "192.0.2.2", "012395"
	site := model.Site{ID: "one", Name: "<Shop>", BotChallenge: model.BotChallengeConfig{Mode: "captcha", TTLSec: 120}}
	other := site
	other.ID = "two"
	pow := site
	pow.BotChallenge.Mode = "pow"
	for _, theme := range []string{"safeline", "linear"} {
		t.Run(theme, func(t *testing.T) {
			get := httptest.NewRequest("GET", "http://shop.test/cart", nil)
			w := httptest.NewRecorder()
			renderCaptcha(w, get, site, ip, "evt", theme, answer)
			page := w.Body.String()
			match := regexp.MustCompile(`name="token" value="([^"]+)"`).FindStringSubmatch(page)
			if w.Code != 429 || len(match) != 2 || len(w.Result().Cookies()) != 0 || strings.Contains(page, "ZgotmplZ") || strings.Contains(page, "crypto.subtle") ||
				!strings.Contains(page, `class="`+theme+` captcha"`) || !strings.Contains(page, `<svg class="digits"`) || !strings.Contains(page, `action="`+CaptchaVerifyPath+`"`) ||
				!strings.Contains(page, "&lt;Shop&gt;") || !strings.Contains(w.Header().Get("Content-Security-Policy"), "form-action 'self'") {
				t.Fatalf("unexpected captcha page: %d %.300s", w.Code, page)
			}
			token := match[1]
			check := func(s model.Site, addr, method, media, body string, want int) *http.Response {
				t.Helper()
				r := httptest.NewRequest(method, CaptchaVerifyPath, strings.NewReader(body))
				r.Header.Set("Content-Type", media)
				rec := httptest.NewRecorder()
				VerifyCaptcha(rec, r, s, addr)
				if rec.Code != want || (want != 200 && len(rec.Result().Cookies()) != 0) {
					t.Fatalf("got %d, want %d, %s", rec.Code, want, rec.Body)
				}
				return rec.Result()
			}
			proof := func(tok, guess string) string { return fmt.Sprintf(`{"token":%q,"answer":%q}`, tok, guess) }
			const media = "application/json"
			body := proof(token, answer)
			check(site, ip, "GET", media, "", 405)
			for _, invalid := range []string{"{}", body + "{}", strings.Repeat(" ", 2048) + body} {
				check(site, ip, "POST", media, invalid, 400)
			}
			check(site, ip, "POST", media, proof(token, "987654"), 403)
			check(site, ip, "POST", media, proof(token+"a", answer), 403)
			check(site, "192.0.2.3", "POST", media, body, 403)
			check(other, ip, "POST", media, body, 403)
			check(pow, ip, "POST", media, body, 403)
			for _, delta := range []time.Duration{-5 * time.Minute, time.Minute} {
				expired := captchaToken(site, ip, answer, time.Now().Add(delta))
				check(site, ip, "POST", media, proof(expired, answer), 403)
			}
			form := url.Values{"token": {token}, "answer": {answer}}
			check(site, ip, "POST", "application/x-www-form-urlencoded", form.Encode(), 200)
			res := check(site, ip, "POST", media, body, 200)
			c := res.Cookies()
			if len(c) != 1 || c[0].Name != CookieName || c[0].Secure || !c[0].HttpOnly || c[0].MaxAge != 120 || c[0].Path != "/" {
				t.Fatalf("bad cookie %v", c)
			}
			get.AddCookie(c[0])
			if !Passed(get, site, ip) || Passed(get, other, ip) || Passed(get, pow, ip) || Passed(get, site, "192.0.2.3") {
				t.Fatal("incorrect captcha pass scope")
			}
		})
	}
}
