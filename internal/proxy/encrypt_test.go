package proxy

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"mogate/internal/model"
)

const samplePage = `<!doctype html><html><body><h1>保密标识 🛡️</h1><script>window.example="</body>"</script></body></html>`

func gzipPayload(t *testing.T, payload string) string {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := io.WriteString(w, payload); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// Decode both embedded values independently so a changing loader around an
// unchanged payload or an incorrect byte/character conversion fails the test.
func checkPayload(t *testing.T, wrapped, want string) (ciphertext, fingerprint string) {
	t.Helper()
	parts := regexp.MustCompile(`atob\("([A-Za-z0-9+/=]*)"\)`).FindAllStringSubmatch(wrapped, -1)
	if len(parts) != 2 || strings.Contains(wrapped, want) {
		t.Fatal("missing encoded data or exposed plaintext")
	}
	key, err := base64.StdEncoding.DecodeString(parts[0][1])
	if err != nil || len(key) != 16 {
		t.Fatal("invalid key")
	}
	payload, err := base64.StdEncoding.DecodeString(parts[1][1])
	if err != nil {
		t.Fatal(err)
	}
	for i := range payload {
		payload[i] ^= key[i%16]
	}
	if string(payload) != want {
		t.Fatal("payload did not round-trip")
	}
	sum := sha256.Sum256(key)
	return parts[1][1], hex.EncodeToString(sum[:4])
}

func TestDynamicProtectProxy(t *testing.T) {
	m, _ := setup(t)
	compressed := gzipPayload(t, samplePage)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=UTF-8")
		w.Header().Set("ETag", `"old"`)
		w.Header().Set("Cache-Control", "public")
		w.Header().Set("X-MoGate-Dynamic-Protect", "forged")
		if r.URL.Path == "/origin/gzip" {
			w.Header().Set("Content-Encoding", "gzip")
			io.WriteString(w, compressed)
			return
		}
		io.WriteString(w, samplePage)
	}))
	defer up.Close()
	site := siteFor(t, up.URL+"/origin")
	site.DynamicEncrypt = model.DefaultDynamicEncrypt()
	site.DynamicEncrypt.Enabled = true
	load(t, m, site)
	var previous string
	for _, path := range []string{"/page", "/page", "/gzip"} {
		resp, body := request(t, up.Client(), site, "app.local", path, "")
		if resp.StatusCode != 200 || resp.Header.Get("X-MoGate-Dynamic-Protect") != "1" ||
			resp.Header.Get("Cache-Control") != "no-store, private" ||
			resp.Header.Get("ETag") != "" || resp.Header.Get("Content-Encoding") != "" ||
			resp.Uncompressed || resp.Header.Get("Content-Length") != strconv.Itoa(len(body)) ||
			strings.Contains(body, "保密标识") || !strings.Contains(body, "document.write(") {
			t.Fatalf("bad protected response %d %v", resp.StatusCode, resp.Header)
		}
		ciphertext, _ := checkPayload(t, body, samplePage)
		if ciphertext == previous {
			t.Fatal("ciphertext reused")
		}
		previous = ciphertext
	}
	for _, path := range []string{"/api/page", "/static/index.html", "/page"} {
		if path == "/page" {
			site.Mode = "bypass"
			load(t, m, site)
		}
		resp, body := request(t, up.Client(), site, "app.local", path, "")
		if body != samplePage || resp.Header.Get("Cache-Control") != "public" || resp.Header.Get("X-MoGate-Dynamic-Protect") != "" {
			t.Fatalf("changed excluded response for %s", path)
		}
	}
}

func TestDynamicProtectLimitsAndSkips(t *testing.T) {
	large := strings.Repeat("z", protectLimit+12345)
	for _, tc := range []struct {
		name, body, contentType, encoding string
	}{
		{"known size", large, "text/html", ""},
		{"unknown size", large, "text/html", ""},
		{"expanded size", gzipPayload(t, large), "text/html", "gzip"},
		{"invalid gzip", "invalid", "text/html", "gzip"},
		{"corrupt gzip", gzipPayload(t, samplePage) + "corrupt", "text/html", "gzip"},
		{"invalid brotli", samplePage, "text/html", "br"},
		{"unsupported encoding", samplePage, "text/html", "deflate"},
		{"unsupported media", samplePage, "application/json", ""},
		{"unsupported charset", samplePage, "text/html;charset=gbk", ""},
		{"invalid UTF-8", "\xff", "text/html", ""},
		{"JS disabled", "alert(1)", "text/javascript", ""},
		{"CSP", samplePage, "text/html", ""},
		{"disabled", samplePage, "text/html", ""},
		{"HEAD", samplePage, "text/html", ""},
		{"non-200", samplePage, "text/html", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			site := model.Site{Mode: "protect", DynamicEncrypt: model.DynamicEncryptConfig{Enabled: true, EncryptHTML: true}}
			resp := &http.Response{StatusCode: 200, Header: make(http.Header), ContentLength: -1, Body: io.NopCloser(strings.NewReader(tc.body))}
			resp.Header.Set("Content-Type", tc.contentType)
			resp.Header.Set("Content-Encoding", tc.encoding)
			switch tc.name {
			case "known size":
				resp.ContentLength = int64(len(tc.body))
			case "CSP":
				resp.Header.Set("Content-Security-Policy", "script-src 'self'")
			case "disabled":
				site.DynamicEncrypt.Enabled = false
			case "HEAD":
				resp.Request = &http.Request{Method: http.MethodHead}
			case "non-200":
				resp.StatusCode = 404
			}
			if err := protectResponse(resp, site, "/"); err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil || string(body) != tc.body || resp.Header.Get("X-MoGate-Dynamic-Protect") != "" || resp.Header.Get("Content-Encoding") != tc.encoding {
				t.Fatalf("passthrough failed, size=%d, err=%v", len(body), err)
			}
		})
	}
}

func TestEncryptPreview(t *testing.T) {
	p, err := EncryptPreview(samplePage, true, true)
	if err != nil {
		t.Fatal(err)
	}
	_, fingerprint := checkPayload(t, p.EncryptedHTML, samplePage)
	if p.KeyFingerprint != fingerprint || p.OriginalBytes != len(samplePage) || p.EncryptedBytes != len(p.EncryptedHTML) || !strings.Contains(p.EncryptedHTML, "console.warn") {
		t.Fatal("invalid preview metadata or missing guard")
	}
	plain, err := EncryptPreview(samplePage, false, true)
	if err != nil || plain.EncryptedHTML != samplePage || plain.KeyFingerprint != "" || plain.EncryptedBytes != plain.OriginalBytes {
		t.Fatal("disabled preview changed payload")
	}
	if _, err := EncryptPreview(strings.Repeat("x", protectLimit+1), true, false); err == nil {
		t.Fatal("oversized preview accepted")
	}
}

func TestDynamicProtectExactLimit(t *testing.T) {
	site := model.Site{Mode: "protect", DynamicEncrypt: model.DynamicEncryptConfig{Enabled: true, EncryptHTML: true}}
	resp := &http.Response{
		StatusCode:    http.StatusOK,
		Body:          io.NopCloser(strings.NewReader(strings.Repeat("x", protectLimit))),
		ContentLength: protectLimit,
		Header:        http.Header{"Content-Type": {"text/html;charset=utf8"}},
	}
	if err := protectResponse(resp, site, "/"); err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	n, err := io.Copy(io.Discard, resp.Body)
	if err != nil || n <= protectLimit || n != resp.ContentLength || resp.Header.Get("X-MoGate-Dynamic-Protect") != "1" {
		t.Fatalf("boundary payload not protected correctly: %d, %v", n, err)
	}
}

func TestLoaderExecution(t *testing.T) {
	const script = `process.stdout.write("脚本");`
	p, err := EncryptPreview(samplePage, true, false)
	if err != nil {
		t.Fatal(err)
	}
	_, remainder, _ := strings.Cut(p.EncryptedHTML, "<script>")
	htmlLoader, _, _ := strings.Cut(remainder, "</script>")
	if strings.Contains(htmlLoader, "console.warn") {
		t.Fatal("guard enabled by default")
	}
	var jsLoader string
	for _, media := range []string{"text/javascript", "application/javascript"} {
		resp := &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(script))}
		resp.Header.Set("Content-Type", media)
		site := model.Site{Mode: "observe", DynamicEncrypt: model.DynamicEncryptConfig{Enabled: true, EncryptJS: true}}
		if err := protectResponse(resp, site, "/app.js"); err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || !bytes.Contains(body, []byte("new Function(")) || resp.Header.Get("X-MoGate-Dynamic-Protect") != "1" {
			t.Fatalf("invalid JS response %v", err)
		}
		jsLoader = string(body)
		checkPayload(t, jsLoader, script)
	}
	t.Run("node", func(t *testing.T) {
		node, err := exec.LookPath("node")
		if err != nil {
			t.Skip("optional execution test requires Node.js")
		}
		cmd := exec.Command(node, "-")
		cmd.Stdin = strings.NewReader(`const atob=s=>Buffer.from(s,"base64").toString("latin1"),TextDecoder=require("util").TextDecoder;
const document={open(){},write(s){process.stdout.write(s)},close(){}};` + htmlLoader + jsLoader)
		got, err := cmd.CombinedOutput()
		if err != nil || string(got) != samplePage+"脚本" {
			t.Fatalf("loader execution: %v %s", err, got)
		}
	})
}
