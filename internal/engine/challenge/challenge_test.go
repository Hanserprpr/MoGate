package challenge

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestProofAndPass(t *testing.T) {
	const ip = "192.0.2.5"
	site := model.Site{ID: "site", BotChallenge: model.BotChallengeConfig{Difficulty: 12, TTLSec: 333}}
	req := httptest.NewRequest("GET", "https://app.example/checkout", nil)
	w := httptest.NewRecorder()
	RenderPoW(w, req, site, ip, "evt-1", model.PageThemeSafeLine)
	body := w.Body.String()
	match := regexp.MustCompile(`const token = "([A-Za-z0-9_.-]+)"`).FindStringSubmatch(body)
	if w.Code != 429 || w.Header().Get("Cache-Control") != "no-store" || len(w.Result().Cookies()) != 0 ||
		len(match) != 2 || !strings.Contains(body, "crypto.subtle.digest") || !strings.Contains(body, VerifyPath) ||
		!strings.Contains(w.Header().Get("Content-Security-Policy"), "connect-src 'self'") {
		t.Fatal(w.Header(), body)
	}
	token := match[1]
	var good, bad string
	for n := 0; good == "" || bad == ""; n++ {
		guess := strconv.Itoa(n)
		hash := sha256.Sum256([]byte(token + ":" + guess))
		if hash[0] == 0 && hash[1] < 16 {
			good = guess
		} else {
			bad = guess
		}
	}
	verify := func(body string, want int) *http.Response {
		t.Helper()
		rec := httptest.NewRecorder()
		Verify(rec, httptest.NewRequest("POST", "https://app.example"+VerifyPath, strings.NewReader(body)), site, ip)
		var result struct {
			OK bool `json:"ok"`
		}
		if rec.Code != want || json.Unmarshal(rec.Body.Bytes(), &result) != nil || result.OK != (want == 200) || (want != 200 && len(rec.Result().Cookies()) != 0) {
			t.Fatalf("verify got %d %s want %d", rec.Code, rec.Body, want)
		}
		return rec.Result()
	}
	for _, body := range []string{"", "[]", "{}", `{"token":"t","nonce":-2}`, `{"token":"t","nonce":null}`, `{"token":"t","nonce":0}{}`, strings.Repeat(" ", 2100) + "{}"} {
		verify(body, 400)
	}
	proof := func(token, nonce string) string { return fmt.Sprintf(`{"token":%q,"nonce":%s}`, token, nonce) }
	verify(proof(token, bad), 403)
	verify(proof(token+"x", good), 403)
	verify(proof(token, strconv.Quote(good)), 200)
	res := verify(proof(token, good), 200)
	cookies := res.Cookies()
	if len(cookies) != 1 || cookies[0].Name != CookieName || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].MaxAge != 333 || cookies[0].Path != "/" {
		t.Fatal(res.Header)
	}
	req.AddCookie(cookies[0])
	req.URL.Path = "/other"
	other := site
	other.ID = "unrelated"
	if !Passed(req, site, ip) || Passed(req, site, "192.0.2.6") || Passed(req, other, ip) {
		t.Fatal("incorrect pass scope")
	}
	other = site
	other.BotChallenge.Difficulty++
	if Passed(req, other, ip) || valid(token, "work", other, ip, tokenLifetime) || valid(token, "work", site, "192.0.2.6", tokenLifetime) {
		t.Fatal("incorrect proof scope")
	}
	for _, invalid := range []string{token, cookies[0].Value + "x", sign("pass", site, ip, strconv.FormatInt(time.Now().Unix()-334, 10))} {
		req.Header.Set("Cookie", CookieName+"="+invalid)
		if Passed(req, site, ip) {
			t.Fatal("accepted invalid pass")
		}
	}
}

func TestChallengeMethodAndDefaults(t *testing.T) {
	site := model.Site{}
	if d, ttl := parameters(site); d != 16 || ttl != 1800 {
		t.Fatal(d, ttl)
	}
	req := httptest.NewRequest("GET", VerifyPath, nil)
	w := httptest.NewRecorder()
	Verify(w, req, site, "::1")
	if w.Code != http.StatusMethodNotAllowed || !json.Valid(w.Body.Bytes()) {
		t.Fatal(w.Code, w.Body)
	}
	req.Method = "POST"
	w = httptest.NewRecorder()
	RenderPoW(w, req, site, "::1", "evt", model.PageThemeSafeLine)
	if !regexp.MustCompile(`retry =\s*false`).MatchString(w.Body.String()) {
		t.Fatal("unsafe request would replay")
	}
}

// Run the exact script from the rendered page against Web Crypto when Node
// is available. Only browser UI and fetch are simulated.
func TestRenderedBrowserProof(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	site := model.Site{ID: "site", BotChallenge: model.BotChallengeConfig{Difficulty: 12}}
	w := httptest.NewRecorder()
	RenderPoW(w, httptest.NewRequest("GET", "/", nil), site, "127.0.0.1", "evt", model.PageThemeLinear)
	match := regexp.MustCompile(`(?s)<script nonce="[^"]+">(.*?)</script>`).FindStringSubmatch(w.Body.String())
	if len(match) != 2 {
		t.Fatal("missing inline script")
	}
	const env = `
globalThis.crypto = require("node:crypto").webcrypto;
const navigator = {cookieEnabled:true};
const document = {getElementById(){ return {}; }};
let proof;
const fetch = async (path, init) => {
  if (path !== "/__mogate_pow/verify" || init.method !== "POST") throw Error("bad request");
  proof = init.body;
  return {ok:true,json:async()=>({ok:true})};
};
const location = {reload(){ process.stdout.write(proof); }};
`
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	got, err := exec.CommandContext(ctx, node, "-e", env+match[1]).CombinedOutput()
	if err != nil || !json.Valid(got) {
		t.Fatalf("browser verification failed: %v %s", err, got)
	}
	w = httptest.NewRecorder()
	Verify(w, httptest.NewRequest("POST", VerifyPath, strings.NewReader(string(got))), site, "127.0.0.1")
	if w.Code != 200 || len(w.Result().Cookies()) != 1 {
		t.Fatalf("browser proof rejected: %d %s", w.Code, w.Body)
	}
}
