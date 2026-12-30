package proxy

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
	"mogate/internal/model"
)

func TestGatewayVisitorLogin(t *testing.T) {
	m, _ := setup(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "origin ", r.Header.Get("Cookie")) }))
	defer origin.Close()
	site := siteFor(t, origin.URL)
	hash, _ := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	site.AuthGate = model.AuthGateConfig{Enabled: true, Username: "visitor", PasswordHash: string(hash), ExcludePaths: []string{"/health", "/assets/"}, Title: "Login <test>"}
	load(t, m, site)
	call := func(method, path, form string, c *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "http://app.local"+path, strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: "app", Value: "value"})
		if c != nil {
			req.AddCookie(c)
		}
		w := httptest.NewRecorder()
		m.serve(endpoint{port: site.ListenPort}, w, req)
		return w
	}
	for _, theme := range []string{"linear", "safeline"} {
		if err := m.SetSettings(model.Settings{PageTheme: theme}); err != nil {
			t.Fatal(err)
		}
		w := call("GET", "/private?a=b", "", nil)
		if w.Code != 401 || !strings.Contains(w.Body.String(), theme+" login") || !strings.Contains(w.Body.String(), "Login &lt;test&gt;") || !strings.Contains(w.Body.String(), `value="/private?a=b"`) || !strings.Contains(w.Body.String(), `action="/__mogate_auth/login"`) {
			t.Fatalf("login page %d: %s", w.Code, w.Body)
		}
	}
	for path, want := range map[string]int{"/health": 200, "/healthcheck": 401, "/assets/s.css": 200, "/assets/../private": 401, "/__mogate_auth/unknown": 404} {
		if got := call("GET", path, "", nil).Code; got != want {
			t.Fatalf("%s %d", path, got)
		}
	}
	form := url.Values{"username": {"visitor"}, "password": {"secret"}, "next": {"/private?a=b"}}
	w := call("POST", "/__mogate_auth/login", form.Encode(), nil)
	if w.Code != 303 || w.Header().Get("Location") != "/private?a=b" || len(w.Result().Cookies()) != 1 {
		t.Fatal(w.Code, w.Header())
	}
	c := w.Result().Cookies()[0]
	if c.Name != "__mogate_site_auth_"+site.ID || !c.HttpOnly || c.MaxAge != 86400 {
		t.Fatal("invalid cookie attributes")
	}
	if got := call("GET", "/private", "", c).Body.String(); got != "origin app=value" {
		t.Fatal(got)
	}
	w = call("POST", "/__mogate_auth/logout", "", c)
	if w.Code != 204 || w.Result().Cookies()[0].MaxAge != -1 {
		t.Fatal(w.Code, w.Header())
	}
	c.Value += "tamper"
	if call("GET", "/private", "", c).Code != 401 {
		t.Fatal("accepted tampered cookie")
	}
	site.Mode = "bypass"
	load(t, m, site)
	if call("GET", "/private", "", nil).Code != 200 {
		t.Fatal("gate active in bypass")
	}
}

func TestGatewayRedirectHotlinkHeaders(t *testing.T) {
	m, sink := setup(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.WriteHeader(200)
	}))
	defer origin.Close()
	site := siteFor(t, origin.URL)
	site.ForceHTTPS = true
	load(t, m, site)
	get := func(path, ref string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "http://app.local:8080"+path, nil)
		if ref != "" {
			req.Header.Set("Referer", ref)
		}
		w := httptest.NewRecorder()
		m.serve(endpoint{port: site.ListenPort}, w, req)
		return w
	}
	w := get("/a%2Fb?q=a%20b", "")
	if w.Code != 301 || w.Header().Get("Location") != "https://app.local/a%2Fb?q=a%20b" {
		t.Fatal(w.Code, w.Header())
	}
	if get("/.well-known/acme-challenge/test", "").Code != 200 {
		t.Fatal("redirected ACME")
	}
	site.HTTPSPort = 8443
	load(t, m, site)
	if h := get("/", "").Header().Get("Location"); h != "https://app.local:8443/" {
		t.Fatal(h)
	}
	site.ForceHTTPS = false
	site.Hotlink = model.HotlinkConfig{Enabled: true, AllowedDomains: []string{"*.example.org"}, Extensions: []string{".png"}}
	site.SecurityHeaders = model.SecurityHeadersConfig{Enabled: true, HSTS: true, XFrameOptions: "SAMEORIGIN", XContentTypeNosniff: true, ReferrerPolicy: "no-referrer", CSP: "default-src 'self'"}
	load(t, m, site)
	for ref, want := range map[string]int{"": 403, "https://app.local:1234/": 200, "https://cdn.example.org": 200, "https://example.org": 403, "https://fakeexample.org": 403, "https://evil.net": 403} {
		w := get("/file.PNG", ref)
		if w.Code != want {
			t.Fatalf("ref %q status %d", ref, w.Code)
		}
		if w.Code == 403 {
			if w.Header().Get("X-MoGate-Engine") != "hotlink" || (<-sink.events).AttackType != "Hotlink" {
				t.Fatal(w.Header())
			}
		}
	}
	h := get("/page", "").Header()
	if h.Get("X-Frame-Options") != "DENY" || h.Get("Content-Security-Policy") != "default-src 'self'" || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") != "no-referrer" || h.Get("Strict-Transport-Security") != "" {
		t.Fatal(h)
	}
	tlsOrigin := httptest.NewTLSServer(http.NotFoundHandler())
	defer tlsOrigin.Close()
	cert := tlsOrigin.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	site.TLSEnabled = true
	site.CertPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
	site.KeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	site.Hotlink.AllowEmptyReferer = true
	site.SecurityHeaders.Overwrite = true
	load(t, m, site)
	resp, _ := request(t, tlsOrigin.Client(), site, "app.local", "/file.png", "")
	if resp.StatusCode != 200 || resp.Header.Get("Strict-Transport-Security") == "" || resp.Header.Get("X-Frame-Options") != "SAMEORIGIN" {
		t.Fatal(resp.StatusCode, resp.Header)
	}
}

func TestGatewayUploadGuard(t *testing.T) {
	m, sink := setup(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		w.Write(raw)
	}))
	defer origin.Close()
	site := siteFor(t, origin.URL)
	site.UploadGuard = model.UploadGuardConfig{Enabled: true, MaxBodyMB: 1, AllowedExtensions: []string{"png", "jpg"}}
	load(t, m, site)
	for name, want := range map[string]int{"image.png": 200, "file.PHp. ": 403, "image.png.php": 403, "file.exe": 403, "file.pdf": 403, "photo.php.jpg": 200, "big.png": 413} {
		var b bytes.Buffer
		writer := multipart.NewWriter(&b)
		part, err := writer.CreateFormFile("upload", name)
		if err != nil {
			t.Fatal(err)
		}
		n := 300 << 10
		if name == "big.png" {
			n = 1 << 20
		}
		part.Write(bytes.Repeat([]byte("x"), n))
		writer.Close()
		req := httptest.NewRequest("POST", "http://app.local/file", bytes.NewReader(b.Bytes()))
		req.Header.Set("Content-Type", writer.FormDataContentType())
		req.ContentLength = -1
		w := httptest.NewRecorder()
		m.serve(endpoint{port: site.ListenPort}, w, req)
		if w.Code != want {
			t.Fatalf("%s: %d", name, w.Code)
		}
		if want == 200 {
			if !bytes.Equal(w.Body.Bytes(), b.Bytes()) {
				t.Fatalf("body changed on replay got %d expected %d", w.Body.Len(), b.Len())
			}
		} else {
			e := <-sink.events
			if w.Header().Get("X-MoGate-Engine") != "upload" || e.AttackType != "MaliciousUpload" {
				t.Fatal(w.Header())
			}
			if want == 413 && (!strings.Contains(e.RuleMsg, "已读取至少 1048577 字节") || !strings.Contains(e.RuleMsg, "上限 1 MiB")) {
				t.Fatal(e.RuleMsg)
			}
		}
	}
	req := httptest.NewRequest("PUT", "http://app.local/file", strings.NewReader(strings.Repeat("a", 1<<20+1)))
	w := httptest.NewRecorder()
	m.serve(endpoint{port: site.ListenPort}, w, req)
	if w.Code != 413 {
		t.Fatal(w.Code)
	}
	if e := <-sink.events; !strings.Contains(e.RuleMsg, "Content-Length 声明 1048577 字节") {
		t.Fatal(e.RuleMsg)
	}
}
