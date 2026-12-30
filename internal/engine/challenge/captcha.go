package challenge

import (
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	visual "math/rand/v2"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"mogate/internal/model"
	"mogate/internal/visitor"
)

const (
	CaptchaVerifyPath = "/__mogate_captcha/verify"
	captchaLifetime   = 300
)

//go:embed captcha.html
var captchaScript string

var captchaPage = visitor.New("captcha", captchaScript)

// Include the expected digest only in the MAC input. Publishing a plain digest
// would allow an offline dictionary search over the small answer space.
func captchaPurpose(answer string) string {
	sum := sha256.Sum256([]byte(answer))
	return "captcha:" + base64.RawURLEncoding.EncodeToString(sum[:])
}

func captchaToken(site model.Site, ip, answer string, now time.Time) string {
	return sign(captchaPurpose(answer), site, ip, strconv.FormatInt(now.Unix(), 10)+"."+randomID())
}

// Paint the six glyphs as one path with jittered, interleaved segments.
// No text, individual glyph IDs or fixed digit paths are sent to the browser.
// Randomness here is cosmetic. Only crypto/rand chooses the answer and token.
func captchaPath(answer string) string {
	segments := [...]string{"abcdef", "bc", "abged", "abgcd", "fgbc", "afgcd", "afgecd", "abc", "abcdefg", "abfgcd"}
	lines := [...][4]int{{1, 0, 15, 0}, {16, 1, 16, 13}, {16, 15, 16, 27}, {15, 28, 1, 28}, {0, 27, 0, 15}, {0, 13, 0, 1}, {1, 14, 15, 14}}
	var strokes [42][4]int
	n := 0
	for i, digit := range answer {
		x, y := 11+i*29+visual.IntN(5), 9+visual.IntN(10)
		tilt := visual.IntN(9) - 4
		for _, segment := range segments[digit-'0'] {
			line := lines[segment-'a']
			for j := 0; j < 4; j += 2 {
				u, v := line[j], line[j+1]
				line[j] = x + u + (v-14)*tilt/20 + visual.IntN(3) - 1
				line[j+1] = y + v - (u-8)*tilt/20 + visual.IntN(3) - 1
			}
			strokes[n] = line
			n++
		}
	}
	visual.Shuffle(n, func(i, j int) { strokes[i], strokes[j] = strokes[j], strokes[i] })
	var path strings.Builder
	path.Grow(16 * n)
	for _, s := range strokes[:n] {
		fmt.Fprintf(&path, "M%d %dL%d %d", s[0], s[1], s[2], s[3])
	}
	return path.String()
}

func captchaAnswer() (string, error) {
	number, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", number.Int64()), nil
}

func captchaNoise() [4]int {
	return [4]int{visual.IntN(44) + 6, visual.IntN(44) + 6, visual.IntN(44) + 6, visual.IntN(44) + 6}
}

func RenderCaptcha(w http.ResponseWriter, r *http.Request, site model.Site, ip, eventID, pageTheme string) {
	answer, err := captchaAnswer()
	if err != nil {
		http.Error(w, "challenge unavailable", http.StatusServiceUnavailable)
		return
	}
	renderCaptcha(w, r, site, ip, eventID, pageTheme, answer)
}

func renderCaptcha(w http.ResponseWriter, r *http.Request, site model.Site, ip, eventID, pageTheme, answer string) {
	nonce := randomID()
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; style-src 'nonce-"+nonce+"'; script-src 'nonce-"+nonce+"'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	w.WriteHeader(http.StatusTooManyRequests)
	name := site.Name
	if name == "" {
		name = r.Host
	}
	captchaPage.Execute(w, struct {
		visitor.Page
		Token, EventID, VerifyPath string
		Digits                     string
		Noise                      [4]int
		Retry                      bool
	}{
		Page: visitor.Page{Theme: pageTheme, Nonce: nonce, Site: name, Badge: "SECURITY CHECK · CAPTCHA",
			Title: "请完成人机验证", Subtitle: "输入图中的 6 位数字。验证码 5 分钟内有效。"},
		Token: captchaToken(site, ip, answer, time.Now()), EventID: eventID, VerifyPath: CaptchaVerifyPath,
		Digits: captchaPath(answer), Noise: captchaNoise(),
		Retry: r.Method == http.MethodGet,
	})
}

// VerifyCaptcha accepts both the plain HTML form and the enhanced JSON form.
func VerifyCaptcha(w http.ResponseWriter, r *http.Request, site model.Site, ip string) {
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
		Token  string `json:"token"`
		Answer string `json:"answer"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if media == "application/x-www-form-urlencoded" {
		if r.ParseForm() == nil {
			input.Token, input.Answer = r.PostForm.Get("token"), r.PostForm.Get("answer")
		}
	} else {
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if dec.Decode(&input) != nil || dec.Decode(new(any)) != io.EOF {
			fail(http.StatusBadRequest, "invalid captcha request")
			return
		}
	}
	input.Answer = strings.TrimSpace(input.Answer)
	if input.Token == "" || input.Answer == "" {
		fail(http.StatusBadRequest, "token and answer required")
		return
	}
	if site.BotChallenge.Mode != "captcha" || !valid(input.Token, captchaPurpose(input.Answer), site, ip, captchaLifetime) {
		fail(http.StatusForbidden, "invalid or expired captcha")
		return
	}
	issuePass(w, r, site, ip)
	if media == "application/x-www-form-urlencoded" && strings.Contains(r.Header.Get("Accept"), "text/html") {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	io.WriteString(w, `{"ok":true}`)
}
