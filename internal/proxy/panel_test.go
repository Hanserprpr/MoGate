package proxy

import (
	"fmt"
	"mogate/internal/model"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPanelStaticVerification(t *testing.T) {
	m, _ := setup(t)
	dir := t.TempDir()
	asset(t, dir, ".well-known/acme-challenge/id", "proof")
	asset(t, dir, ".well-known/.env", "secret")
	asset(t, dir, ".well-known/index.html", "no listing")
	asset(t, dir, ".env", "secret")
	if err := os.Symlink("../.env", filepath.Join(dir, ".well-known/link")); err != nil {
		t.Fatal(err)
	}
	s := siteFor(t, "")
	s.Routes = []model.PathRoute{{Path: "/.well-known", Root: dir}, {Path: "/", Root: dir}}
	load(t, m, s)
	fetchPath(t, s, "GET", "/.well-known/acme-challenge/id", 404)
	s.Web = &model.WebConfig{BaotaCompat: true}
	load(t, m, s)
	if _, b := fetchPath(t, s, "GET", "/.well-known/acme-challenge/id", 200); b != "proof" {
		t.Fatal(b)
	}
	for _, path := range []string{"/.well-known/", "/.well-known/.env", "/.well-known/link", "/.env"} {
		fetchPath(t, s, "GET", path, 404)
	}
}
func TestPanel497(t *testing.T) {
	m, _ := setup(t)
	s := siteFor(t, "http://127.0.0.1:8181")
	pair, _ := makeCachedPair(t, "app.local", time.Now().Add(time.Hour))
	s.CertPEM, s.KeyPEM, s.TLSEnabled = string(pair), string(pair), true
	load(t, m, s)
	fetchPath(t, s, "GET", "/", 400)
	s.Web = &model.WebConfig{Redirect497: true}
	load(t, m, s)
	h, _ := fetchPath(t, s, "GET", "/a%20b?c=1", 302)
	if h.Get("Location") != "https://app.local/a%20b?c=1" {
		t.Fatal(h)
	}
	s.Domains = []string{"other.local"}
	fetchPath(t, s, "GET", "/", 400)
}
func TestPanelForward(t *testing.T) {
	m, _ := setup(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Header.Get("X-Forwarded-For"), "|", r.Header.Get("X-Forwarded-Proto"), "|", r.Header.Get("X-Real-Port"))
	}))
	defer up.Close()
	s := siteFor(t, up.URL)
	s.Web = &model.WebConfig{BaotaCompat: true}
	s.Web.RequestHeaders = []model.HeaderRule{{Name: "REMOTE-HOST", Value: "$remote_addr"}}
	load(t, m, s)
	_, b := fetchPath(t, s, "GET", "/", 200, "X-Real-Port", "fake", "X-Forwarded-Ssl", "on", "X-Forwarded-For", "192.0.2.3")
	if !strings.HasPrefix(b, "127.0.0.1|http|") || strings.HasSuffix(b, "|") || strings.HasSuffix(b, "fake") {
		t.Fatal(b)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("X-Forwarded-For", "192.0.2.3, 203.0.113.1, 127.0.0.2")
	rs, err := NewRealIPResolver(model.Settings{RealIPMode: "xff", TrustedProxies: []string{"127.0.0.0/8"}})
	if err != nil || rs.forwardedChain(r, rs.Resolve(r)) != "203.0.113.1, 127.0.0.2, 127.0.0.1" {
		t.Fatal(err, rs.forwardedChain(r, rs.Resolve(r)))
	}
}

func TestPanelOAuthAndVerificationPrecedence(t *testing.T) {
	m, _ := setup(t)
	dir := t.TempDir()
	asset(t, dir, ".well-known/acme-challenge/id", "proof")
	up := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Header.Get("X-Forwarded-Proto"), "|", r.Header.Get("X-Forwarded-Host"))
	})
	s := siteFor(t, "")
	s.Web = &model.WebConfig{BaotaCompat: true}
	s.Routes = []model.PathRoute{
		{Path: "/.well-known/oauth-authorization-server", Exact: true, Upstreams: []model.Upstream{{URL: up}}, Policy: &model.HTTPPolicy{RequestHeaders: []model.HeaderRule{{Name: "X-Forwarded-Ssl", Value: "on"}}}},
		{Path: "/.well-known/", Root: dir, Indexes: []string{"index.htm"}},
		{Path: "/", Priority: true, Redirect: &model.Redirect{Code: 301, Location: "https://$host$request_uri"}},
	}
	load(t, m, s)
	if _, b := fetchPath(t, s, "GET", "/.well-known/oauth-authorization-server", 200); b != "https|app.local" {
		t.Fatal(b)
	}
	if _, b := fetchPath(t, s, "GET", "/.well-known/acme-challenge/id", 200); b != "proof" {
		t.Fatal(b)
	}
	h, _ := fetchPath(t, s, "GET", "/else?p=1", 301)
	if h.Get("Location") != "https://app.local/else?p=1" {
		t.Fatal(h)
	}
}
