// Package authgate authenticates site visitors independently from console users.
package authgate

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
	"mogate/internal/model"
	"mogate/internal/visitor"
)

const (
	prefix = "/__mogate_auth/"
	login  = prefix + "login"
	logout = prefix + "logout"
)

var (
	page = sync.OnceValue(func() *template.Template { return visitor.New("login", "") })
	// Like the browser challenge, restart invalidates existing sessions.
	key         = sync.OnceValue(func() []byte { b := make([]byte, 32); rand.Read(b); return b })
	originCheck = http.NewCrossOriginProtection()
)

func signed(site model.Site, expires string) string {
	mac := hmac.New(sha256.New, key())
	cfg := site.AuthGate
	json.NewEncoder(mac).Encode([]string{site.ID, cfg.Username, cfg.PasswordHash, strconv.Itoa(cfg.TTLSec), expires})
	return expires + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func valid(site model.Site, value string) bool {
	expires, _, ok := strings.Cut(value, ".")
	ts, err := strconv.ParseInt(expires, 10, 64)
	return ok && err == nil && ts > time.Now().Unix() &&
		hmac.Equal([]byte(value), []byte(signed(site, expires)))
}

// Bound both the number of callers waiting on bcrypt and the size of the
// per-site/client counters. Expired counters disappear on the next window.
var attempts struct {
	sync.Mutex
	resetAt time.Time
	clients map[[2]string]int
	working int
}

func acquire(siteID, ip string) bool {
	attempts.Lock()
	defer attempts.Unlock()
	if now := time.Now(); !now.Before(attempts.resetAt) {
		attempts.clients = make(map[[2]string]int)
		attempts.resetAt = now.Add(time.Minute)
	}
	k := [2]string{siteID, ip}
	if attempts.working >= 4 || attempts.clients[k] >= 6 || (len(attempts.clients) >= 8192 && attempts.clients[k] == 0) {
		return false
	}
	attempts.clients[k]++
	attempts.working++
	return true
}

func release() {
	attempts.Lock()
	attempts.working--
	attempts.Unlock()
}

func localTarget(raw string) string {
	u, err := url.ParseRequestURI(raw)
	if err != nil || u.IsAbs() || u.Host != "" || !strings.HasPrefix(raw, "/") ||
		strings.HasPrefix(u.Path, "//") || strings.ContainsAny(u.Path, "\\\r\n") {
		return "/"
	}
	return u.RequestURI()
}

func render(w http.ResponseWriter, site model.Site, theme, next string, failed bool) {
	nonce := rand.Text()
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'nonce-"+nonce+"'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
	message := "请输入站点访问凭据，验证后将返回原页面。"
	if failed {
		message = "用户名或密码错误，请重新输入。"
	}
	w.WriteHeader(http.StatusUnauthorized)
	page().Execute(w, struct {
		visitor.Page
		Next string
	}{visitor.Page{Theme: theme, Nonce: nonce, Site: site.Name, Badge: "SITE ACCESS", Title: site.AuthGate.Title, Subtitle: message}, next})
}

func excluded(p string, paths []string) bool {
	if (p != "/" && path.Clean(p) != strings.TrimSuffix(p, "/")) || strings.Contains(p, "\\") {
		return false
	}
	for _, allowed := range paths {
		if p == allowed || (allowed != "/" && strings.HasSuffix(allowed, "/") && strings.HasPrefix(p, allowed)) {
			return true
		}
	}
	return false
}

// Handle returns true when the request terminates here. Never forward the
// credential form to an origin, including during a policy change.
func Handle(w http.ResponseWriter, r *http.Request, site model.Site, ip, theme string) bool {
	cfg := site.AuthGate
	internal := strings.HasPrefix(r.URL.Path, prefix)
	if !cfg.Enabled || site.Mode == "bypass" {
		if internal {
			http.NotFound(w, r)
		}
		return internal
	}
	cookie := &http.Cookie{Name: "__mogate_site_auth_" + site.ID, Path: "/", Secure: r.TLS != nil, HttpOnly: true, SameSite: http.SameSiteLaxMode}
	if !internal {
		if excluded(r.URL.Path, cfg.ExcludePaths) {
			return false
		}
		if c, err := r.Cookie(cookie.Name); err == nil && valid(site, c.Value) {
			return false
		}
		w.Header().Set("Cache-Control", "no-store")
		render(w, site, theme, localTarget(r.URL.RequestURI()), false)
		return true
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path != login && r.URL.Path != logout {
		http.NotFound(w, r)
		return true
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return true
	}
	if originCheck.Check(r) != nil {
		http.Error(w, "Invalid origin", http.StatusForbidden)
		return true
	}
	if r.URL.Path == logout {
		cookie.MaxAge = -1
		http.SetCookie(w, cookie)
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if r.ParseForm() != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return true
	}
	if !acquire(site.ID, ip) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "Too many login attempts", http.StatusTooManyRequests)
		return true
	}
	password := r.PostForm.Get("password")
	err := bcrypt.CompareHashAndPassword([]byte(cfg.PasswordHash), []byte(password))
	release()
	next := localTarget(r.PostForm.Get("next"))
	if err != nil || len(password) > 72 || r.PostForm.Get("username") != cfg.Username {
		render(w, site, theme, next, true)
		return true
	}
	cookie.MaxAge = cfg.TTLSec
	cookie.Value = signed(site, strconv.FormatInt(time.Now().Unix()+int64(cfg.TTLSec), 10))
	http.SetCookie(w, cookie)
	http.Redirect(w, r, next, http.StatusSeeOther)
	return true
}
