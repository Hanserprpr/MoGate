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

func TestPanelRedirectFirst(t *testing.T) {
	m, _ := setup(t)
	rule := model.CustomRule{ID: "verify", Enabled: true, Action: "block", Logic: "AND", Conditions: []model.Condition{{Field: "header", Key: "X-Origin-Verify", Operator: "neq", Value: "fixture"}}}
	if err := m.pipeline.Reload(model.Policy{CustomRules: []model.CustomRule{rule}}); err != nil {
		t.Fatal(err)
	}
	up := localOrigin(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	s := model.Site{ID: "sample", Name: "Sample", ListenPort: 80, Domains: []string{"forum.example"}, Enabled: true, Mode: "protect", Web: &model.WebConfig{BaotaCompat: true, BaotaRedirectFirst: true}, Routes: []model.PathRoute{
		{Path: "/.well-known/oauth-authorization-server", Exact: true, Upstreams: []model.Upstream{{URL: up}}},
		{Path: "/.well-known/oauth-protected-resource/mcp", Exact: true, Upstreams: []model.Upstream{{URL: up}}},
		{Path: "/.well-known/", Root: t.TempDir()},
		{Path: "/other", Exact: true, Upstreams: []model.Upstream{{URL: up}}},
		{Path: "/", Priority: true, Redirect: &model.Redirect{Code: 301, Location: "https://$host$request_uri"}},
	}}
	// Exercise the real handler without binding port 80.
	install := func(s model.Site) endpoint {
		t.Helper()
		route, err := compile(s, m.transport)
		if err != nil {
			t.Fatal(err)
		}
		tab := routingTable{}
		k := endpoint{"127.0.0.1", 80}
		if err := tab.addHost(route, k, false); err != nil {
			t.Fatal(err)
		}
		m.routes.Store(&tab)
		return k
	}
	k := install(s)
	check := func(host, path, token string, want int) {
		t.Helper()
		req := httptest.NewRequest("GET", path, nil)
		req.Host = host
		if token != "" {
			req.Header.Set("X-Origin-Verify", token)
		}
		w := httptest.NewRecorder()
		m.serve(k, w, req)
		if w.Code != want {
			t.Fatalf("%s %s got %d want %d", host, path, w.Code, want)
		}
		if want == 301 && w.Header().Get("Location") != "https://forum.example"+path {
			t.Fatal(w.Header())
		}
	}
	for _, token := range []string{"", "wrong", "fixture"} {
		check("FORUM.example:80", "/a%20b?next=1&b=2", token, 301)
	}
	for _, p := range []string{"/.well-known/oauth-authorization-server", "/.well-known/oauth-protected-resource/mcp", "/other"} {
		check("forum.example", p, "", 403)
		check("forum.example", p, "fixture", 204)
	}
	for _, p := range []string{"/.well-known/acme-challenge/token", "/x/.well-known/a", "/__mogate_selftest__"} {
		check("forum.example", p, "", 403)
	}
	for _, h := range []string{"other.example", "forum.example:81", "forum.example.invalid"} {
		check(h, "/", "", 403)
	}
	s.Web.BaotaRedirectFirst = false
	install(s)
	check("forum.example", "/", "", 403)
	check("forum.example", "/", "fixture", 301)
	s.Web.BaotaRedirectFirst = true
	for _, modify := range []func(*model.Site){
		func(s *model.Site) { s.ListenPort = 8080 },
		func(s *model.Site) { s.Web.BaotaCompat = false },
		func(s *model.Site) { s.TLSEnabled = true },
		func(s *model.Site) { s.Routes[4].Redirect.Location = "https://other.example/" },
		func(s *model.Site) { s.Routes[4].Redirect.Code = 302 },
	} {
		bad := s
		bad.Web = new(*s.Web)
		bad.Routes = append([]model.PathRoute(nil), s.Routes...)
		bad.Routes[4].Redirect = new(*s.Routes[4].Redirect)
		modify(&bad)
		if ValidateSite(bad) == nil {
			t.Fatal("accepted incompatible early redirect")
		}
	}
}

func TestPanelSingleEdgeIsolation(t *testing.T) {
	m, _ := setup(t)
	up := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Header.Get("X-Real-IP"), "|", r.Header.Get("X-Forwarded-For"))
	})
	s := siteFor(t, up)
	s.Web = &model.WebConfig{BaotaCompat: true, RealIP: &model.SiteRealIP{Header: "X-Forwarded-For", TrustedProxies: []string{"127.0.0.1/32"}}}
	other := s
	other.ID = "other"
	other.Domains = []string{"other.local"}
	other.Web = &model.WebConfig{BaotaCompat: true}
	load(t, m, s, other)
	check := func(site model.Site, chain, want string) {
		t.Helper()
		_, b := fetchPath(t, site, "GET", "/", 200, "X-Forwarded-For", chain)
		if b != want {
			t.Fatalf("%s got %q want %q", site.ID, b, want)
		}
	}
	check(s, "192.0.2.33, 203.0.113.7", "203.0.113.7|203.0.113.7, 127.0.0.1")
	check(s, "192.0.2.33, 2001:db8::9", "2001:db8::9|2001:db8::9, 127.0.0.1")
	check(s, "192.0.2.33, 127.0.0.1", "127.0.0.1|127.0.0.1")
	check(s, "192.0.2.33, broken", "127.0.0.1|127.0.0.1")
	check(other, "192.0.2.33", "127.0.0.1|127.0.0.1")
}

func TestPanelCombinedRoutes(t *testing.T) {
	m, _ := setup(t)
	up := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Header.Get("X-Default")+"|"+r.URL.RequestURI())
	})
	dir := t.TempDir()
	asset(t, dir, ".well-known/acme-challenge/x", "proof")
	asset(t, dir, "legal/index.html", "terms")
	pair, _ := makeCachedPair(t, "app.local", time.Now().Add(time.Hour))
	s := model.Site{ID: "secure", Domains: []string{"app.local"}, Enabled: true, Mode: "protect", TLSEnabled: true, ListenPort: 443, ListenAddresses: []string{"127.0.0.1"}, CertPEM: string(pair), KeyPEM: string(pair), Upstreams: []model.Upstream{{URL: up}},
		Web:    &model.WebConfig{BaotaCompat: true, PanelGuard: true, HTTP2: true, PanelHTTP: &model.PanelHTTP{Addresses: []string{"127.0.0.1", "::1"}, RedirectRoot: true}, DefaultProxy: &model.HTTPPolicy{RequestHeaders: []model.HeaderRule{{Name: "X-Default", Value: "yes"}}}},
		Routes: []model.PathRoute{{Path: "/.well-known/oauth-authorization-server", Exact: true, Upstreams: []model.Upstream{{URL: up}}}, {Path: "/.well-known/oauth-protected-resource/mcp", Exact: true, Upstreams: []model.Upstream{{URL: up}}}, {Path: "/.well-known", Root: dir}, {Path: "/legal/", Priority: true, Root: dir, Index: "index.html"}}}
	install := func() {
		t.Helper()
		if err := ValidateSite(s); err != nil {
			t.Fatal(err)
		}
		plain, err := s.HTTPView()
		if err != nil || !plain.MergedPlain || plain.TLSEnabled || plain.KeyPEM != "" || plain.Web.HTTP2 {
			t.Fatal("plain", err)
		}
		table := routingTable{}
		for _, site := range []model.Site{plain, s} {
			r, err := compile(site, m.transport)
			if err != nil {
				t.Fatal(err)
			}
			r.configureTransports(m, nil, false)
			if err = table.add(r); err != nil {
				t.Fatal(err)
			}
		}
		if len(table) != 3 || table[endpoint{"::1", 443}] != nil {
			t.Fatal("changed bind scope")
		}
		m.routes.Store(&table)
	}
	check := func(port int, path string, code int, want string) {
		t.Helper()
		scheme := "http"
		if port == 443 {
			scheme = "https"
		}
		req := httptest.NewRequest("GET", scheme+"://app.local"+path, nil)
		req.RequestURI = path
		w := httptest.NewRecorder()
		m.serve(endpoint{"127.0.0.1", port}, w, req)
		if w.Code != code || code == 301 && w.Header().Get("Location") != "https://app.local"+path || want != "" && w.Body.String() != want {
			t.Fatalf("%d %s got %d %s %.80s", port, path, w.Code, w.Header().Get("Location"), w.Body.String())
		}
	}
	install()
	check(80, "/x%20y?q=3", 301, "")
	check(443, "/x?q=3", 200, "yes|/x?q=3")
	for _, port := range []int{80, 443} {
		check(port, "/.well-known/acme-challenge/x", 200, "proof")
		check(port, "/.well-known/example.zip", 403, "")
		for _, p := range []string{"/.well-known/oauth-authorization-server", "/.well-known/oauth-protected-resource/mcp"} {
			check(port, p, 200, "|"+p)
		}
	}
	s.Web.PanelHTTP.RedirectRoot = false
	install()
	check(80, "/x?q=3", 200, "yes|/x?q=3")
	check(80, "/legal/index.html", 200, "terms")
	s.Upstreams = nil
	s.Web.DefaultProxy = nil
	s.Routes = []model.PathRoute{{Path: "/", Root: dir}}
	asset(t, dir, "README.md", "private")
	asset(t, dir, "guide.txt", "guide")
	install()
	check(80, "/guide.txt", 200, "guide")
	check(443, "/README.md", 404, "")
	s.Web.PanelGuard = false
	install()
	check(443, "/README.md", 200, "private")
	s.ForceHTTPS = true
	if ValidateSite(s) == nil {
		t.Fatal("conflicting redirect allowed")
	}
}
