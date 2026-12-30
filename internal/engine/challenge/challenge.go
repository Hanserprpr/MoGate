// Package challenge issues stateless, site- and client-bound proofs. A pass
// exempts a visitor from challenges only, never from ordinary block rules.
package challenge

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"mogate/internal/model"
	"mogate/internal/visitor"
)

const (
	VerifyPath    = "/__mogate_pow/verify"
	CookieName    = "__mogate_pow_pass"
	tokenLifetime = 600
)

// A restart invalidates outstanding challenges and passes.
var key = func() []byte { b := make([]byte, 32); rand.Read(b); return b }()

//go:embed page.html
var pageHTML string

var page = visitor.New("pow", strings.Replace(pageHTML, "/*work*/", workJS, 1))

func parameters(site model.Site) (int, int) {
	d, ttl := site.BotChallenge.Difficulty, site.BotChallenge.TTLSec
	if d < 12 || d > 22 {
		d = 16
	}
	if ttl <= 0 {
		ttl = 1800
	}
	return d, ttl
}

func sign(purpose string, site model.Site, ip, payload string) string {
	d, ttl := parameters(site)
	mac := hmac.New(sha256.New, key)
	json.NewEncoder(mac).Encode([]string{purpose, site.ID, ip, site.BotChallenge.Mode, strconv.Itoa(d), strconv.Itoa(ttl), payload})
	return payload + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func valid(value, purpose string, site model.Site, ip string, lifetime int) bool {
	i := strings.LastIndexByte(value, '.')
	if i < 1 || len(value) > 160 {
		return false
	}
	payload := value[:i]
	stamp, _, _ := strings.Cut(payload, ".")
	issued, err := strconv.ParseInt(stamp, 10, 64)
	now := time.Now().Unix()
	return err == nil && issued > now-int64(lifetime) && issued <= now &&
		hmac.Equal([]byte(value), []byte(sign(purpose, site, ip, payload)))
}

// RobotsRead applies only to the literal public crawler policy path. Never issue a
// pass cookie or skip the remainder of the WAF for this request.
func RobotsRead(r *http.Request) bool {
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		r.URL.Path == "/robots.txt" && r.URL.EscapedPath() == "/robots.txt"
}

// Passed exempts robots.txt reads and checks challenge cookies on other requests.
func Passed(r *http.Request, site model.Site, ip string) bool {
	if RobotsRead(r) {
		return true
	}
	c, err := r.Cookie(CookieName)
	_, ttl := parameters(site)
	return err == nil && valid(c.Value, "pass", site, ip, ttl)
}

func randomID() string {
	var b [18]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func workToken(site model.Site, ip string) string {
	return sign("work", site, ip, strconv.FormatInt(time.Now().Unix(), 10)+"."+randomID())
}

// RenderPoW never sends a pass to the client until a proof has been verified.
func RenderPoW(w http.ResponseWriter, r *http.Request, site model.Site, ip, eventID, pageTheme string) {
	d, _ := parameters(site)
	token := workToken(site, ip)
	nonce := randomID()
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; style-src 'nonce-"+nonce+"'; script-src 'nonce-"+nonce+"'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	w.WriteHeader(http.StatusTooManyRequests)
	name := site.Name
	if name == "" {
		name = r.Host
	}
	retry := r.Method == http.MethodGet
	subtitle := "此过程完全自动，验证通过后将自动跳转至您访问的页面，无需任何操作。"
	if !retry {
		subtitle = "浏览器将自动完成安全校验。验证通过后，请返回上一页重新提交请求。"
	}
	page.Execute(w, struct {
		visitor.Page
		Token, EventID, State, Count, Rate string
		Difficulty, Percent                int
		Progress                           float64
		Retry                              bool
	}{
		Page: visitor.Page{Theme: pageTheme, Site: name, Nonce: nonce, Badge: fmt.Sprintf("SECURITY CHECK · SHA-256 %d-BIT", d),
			Title: "正在验证您的浏览器安全性", Subtitle: subtitle},
		Token: token, EventID: eventID, State: "浏览器正在自动完成安全校验", Count: "0 HASHES", Rate: "— H/s",
		Difficulty: d, Retry: retry,
	})
}

// Difficulty is capped at 22 bits, so only three digest bytes are needed.
func proofOK(token, nonce string, difficulty int) bool {
	sum := sha256.Sum256([]byte(token + ":" + nonce))
	prefix := uint32(sum[0])<<16 | uint32(sum[1])<<8 | uint32(sum[2])
	return prefix>>(24-difficulty) == 0
}

// Verify accepts a decimal nonce as a JSON number or string. It authenticates
// the work token before checking the proof, and never trusts client difficulty.
func Verify(w http.ResponseWriter, r *http.Request, site model.Site, ip string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fail := func(code int, msg string) {
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": msg})
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		fail(http.StatusMethodNotAllowed, "POST required")
		return
	}
	var input struct {
		Token string      `json:"token"`
		Nonce json.Number `json:"nonce"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	dec.DisallowUnknownFields()
	if dec.Decode(&input) != nil || dec.Decode(new(any)) != io.EOF || input.Token == "" {
		fail(http.StatusBadRequest, "invalid proof request")
		return
	}
	if _, err := strconv.ParseUint(input.Nonce.String(), 10, 64); err != nil {
		fail(http.StatusBadRequest, "invalid nonce")
		return
	}
	d, _ := parameters(site)
	if site.BotChallenge.Mode == "captcha" || !valid(input.Token, "work", site, ip, tokenLifetime) || !proofOK(input.Token, input.Nonce.String(), d) {
		fail(http.StatusForbidden, "invalid or expired proof")
		return
	}
	issuePass(w, r, site, ip)
	io.WriteString(w, `{"ok":true}`)
}

func issuePass(w http.ResponseWriter, r *http.Request, site model.Site, ip string) {
	_, ttl := parameters(site)
	now := time.Now().Unix()
	http.SetCookie(w, &http.Cookie{
		Name: CookieName, Value: sign("pass", site, ip, strconv.FormatInt(now, 10)),
		Path: "/", HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode,
		MaxAge: ttl, Expires: time.Unix(now+int64(ttl), 0).UTC(),
	})
}
