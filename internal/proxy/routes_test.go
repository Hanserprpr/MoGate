package proxy

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"mogate/internal/model"
)

func asset(t *testing.T, root, name, value string) {
	t.Helper()
	dest := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dest, []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
}

func fetchPath(t *testing.T, s model.Site, method, uri string, status int, headers ...string) (http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", s.ListenPort, uri), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = s.Domains[0]
	req.Header.Set("Accept-Encoding", "identity")
	for i := 0; i < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != status {
		t.Fatalf("%s %s got %d %q, want %d: %v", method, uri, resp.StatusCode, data, status, err)
	}
	return resp.Header, string(data)
}

func TestStaticAssets(t *testing.T) {
	m, _ := setup(t)
	root := t.TempDir()
	asset(t, root, "index.html", "app")
	asset(t, root, "docs/index.html", "nested")
	asset(t, root, "docs/test.txt", "0123456789")
	asset(t, root, ".secret", "secret")
	asset(t, root, ".git/config", "secret")
	asset(t, root, "images/logo.svg", "svg")
	asset(t, root, "home.htm", "custom")
	for name, target := range map[string]string{"outside": t.TempDir(), "link": "docs", "hidden": ".secret"} {
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	s := siteFor(t, "")
	s.HealthCheck.Enabled = true
	s.Routes = []model.PathRoute{
		{Path: "/", Root: root, SPA: true, CacheSeconds: 600},
		{Path: "/files/", Root: filepath.Join(root, "images"), Alias: true},
		{Path: "/custom/", Root: root, Alias: true, Index: "home.htm"},
	}
	load(t, m, s)
	for uri, want := range map[string]string{"/": "app", "/docs/": "nested", "/settings/me?x=1": "app", "/files/logo.svg": "svg", "/custom/": "custom"} {
		h, got := fetchPath(t, s, "GET", uri, 200)
		if got != want || (want == "app" && h.Get("Cache-Control") != "no-cache") {
			t.Fatal(uri, h, got)
		}
	}
	for _, uri := range []string{"/missing.js", "/files/missing", "/.secret", "/%2econfig", "/.git/config", "/hidden", "/link/test.txt", "/outside/", "/docs/test.txt/"} {
		fetchPath(t, s, "GET", uri, 404)
	}
	for _, uri := range []string{"/../file", "/%2e%2e/file", "/docs//test.txt", "/docs%5Ctest"} {
		fetchPath(t, s, "GET", uri, 400)
	}
	h, _ := fetchPath(t, s, "GET", "/docs?q=1", 301)
	if h.Get("Location") != "/docs/?q=1" {
		t.Fatal(h)
	}
	h, _ = fetchPath(t, s, "POST", "/docs/", 405)
	if h.Get("Allow") != "GET, HEAD" {
		t.Fatal(h)
	}
	h, body := fetchPath(t, s, "HEAD", "/docs/test.txt", 200)
	if body != "" || h.Get("Content-Length") != "10" || h.Get("ETag") == "" || h.Get("Last-Modified") == "" || h.Get("Cache-Control") != "max-age=600" {
		t.Fatal(h, body)
	}
	fetchPath(t, s, "GET", "/docs/test.txt", 304, "If-None-Match", h.Get("ETag"))
	_, body = fetchPath(t, s, "GET", "/docs/test.txt", 206, "Range", "bytes=1-3")
	if body != "123" {
		t.Fatal(body)
	}
	var zipped bytes.Buffer
	g := gzip.NewWriter(&zipped)
	g.Write([]byte("0123456789"))
	g.Close()
	asset(t, root, "docs/test.txt.gz", zipped.String())
	h, body = fetchPath(t, s, "GET", "/docs/test.txt", 200, "Accept-Encoding", "br, gzip")
	if body != zipped.String() || h.Get("Content-Encoding") != "gzip" || !strings.HasPrefix(h.Get("Content-Type"), "text/plain") {
		t.Fatal(h, body)
	}
	var encoded bytes.Buffer
	br := brotli.NewWriter(&encoded)
	br.Write([]byte("0123456789"))
	br.Close()
	asset(t, root, "docs/test.txt.br", encoded.String())
	h, body = fetchPath(t, s, "GET", "/docs/test.txt", 200, "Accept-Encoding", "gzip;q=0.4, br")
	if h.Get("Content-Encoding") != "br" || body != encoded.String() {
		t.Fatal(h, body)
	}
	h, body = fetchPath(t, s, "GET", "/docs/test.txt", 206, "Accept-Encoding", "br", "Range", "bytes=1-3")
	if h.Get("Content-Encoding") != "" || body != "123" {
		t.Fatal(h, body)
	}
}

func TestPathSelectionAndPools(t *testing.T) {
	m, _ := setup(t)
	origin := func(label string) string {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { fmt.Fprint(w, label, req.URL.RequestURI()) }))
		t.Cleanup(server.Close)
		return server.URL
	}
	a, b := origin("a"), origin("b")
	nodes := func(u string) []model.Upstream { return []model.Upstream{{URL: u}} }
	s := siteFor(t, a+"/default")
	s.Routes = []model.PathRoute{
		{Path: "/api/", Upstreams: nodes(a)},
		{Path: "/api/v2/", StripPrefix: true, Upstreams: nodes(b + "/service/")},
		{Path: "/api/v2/", Exact: true, StripPrefix: true, Upstreams: nodes(a + "/exact")},
		{Path: "/pool/", StripPrefix: true, Upstreams: []model.Upstream{{URL: a}, {URL: b}}},
		{Path: "/legacy/", StripPrefix: true, Upstreams: nodes(a + "/prefix")},
	}
	load(t, m, s)
	for uri, want := range map[string]string{"/other": "a/default/other", "/api/test?a=1": "a/api/test?a=1", "/api/v2/": "a/exact", "/api/v2/x?q=1": "b/service/x?q=1", "/api/%762/a%2Fb": "b/service/a%2Fb", "/legacy/file": "a/prefixfile", "/pool/abc": "a/abc"} {
		_, got := fetchPath(t, s, "POST", uri, 200)
		if got != want {
			t.Fatal(uri, got, want)
		}
	}
	s.Upstream = ""
	load(t, m, s)
	fetchPath(t, s, "GET", "/other", 404)
	_, got := fetchPath(t, s, "GET", "/pool/abc", 200)
	if got != "b/abc" {
		t.Fatal("pool reset on reload", got)
	}
	current := m.routes.Load()
	model.NormalizeSite(&s)
	p := current.pathPoolFor(s, s.Routes[3])
	p.update(0, 0, "offline")
	if m.RouteStats(s)[3].Upstreams[0].Healthy {
		t.Fatal("path health not reported")
	}
	_, got = fetchPath(t, s, "GET", "/pool/abc", 200)
	if got != "b/abc" {
		t.Fatal("unhealthy origin used", got)
	}
}

func TestStaticProtection(t *testing.T) {
	m, sink := setup(t)
	root := t.TempDir()
	asset(t, root, "index.html", "contact 13812345678")
	asset(t, root, "exclude.html", "plain")
	asset(t, root, "index.html.gz", "protected sidecar")
	asset(t, root, "banner.png", "protected image")
	s := siteFor(t, "")
	s.Routes = []model.PathRoute{{Path: "/", Root: root}}
	s.Hotlink = model.HotlinkConfig{Enabled: true, AllowEmptyReferer: true}
	s.SecurityHeaders.Enabled = true
	s.SecurityHeaders.XFrameOptions = "DENY"
	s.DLP = model.DLPConfig{Enabled: true, Action: "mask", DetectPhone: true}
	load(t, m, s)
	fetchPath(t, s, "GET", "/index.html.gz", 404)
	fetchPath(t, s, "GET", "/banner.png", 403, "Referer", "https://other.example.org/")
	h, got := fetchPath(t, s, "GET", "/", 200, "Range", "bytes=0-8")
	if got != "contact 138****5678" || h.Get("X-MoGate-DLP") != "masked" || h.Get("X-Frame-Options") != "DENY" || h.Get("ETag") != "" {
		t.Fatal(h, got)
	}
	before := sink.blocked.Load()
	s.DLP.Action = "block"
	load(t, m, s)
	_, got = fetchPath(t, s, "GET", "/", 403)
	if strings.Contains(got, "13812345678") || sink.blocked.Load() == before {
		t.Fatal(got)
	}
	s.DLP.Enabled = false
	s.DynamicEncrypt = model.DynamicEncryptConfig{Enabled: true, EncryptHTML: true, ExcludePaths: []string{"/exclude"}}
	load(t, m, s)
	h, got = fetchPath(t, s, "GET", "/", 200)
	if strings.Contains(got, "13812345678") || h.Get("X-MoGate-Dynamic-Protect") != "1" {
		t.Fatal(h, got)
	}
	_, got = fetchPath(t, s, "GET", "/exclude.html", 200)
	if got != "plain" {
		t.Fatal("lost original path")
	}
}

func TestInvalidPathRules(t *testing.T) {
	s := siteFor(t, "")
	root := t.TempDir()
	for _, bad := range [][]model.PathRoute{
		{{Path: "/", Root: "/"}}, {{Path: "/", Root: "relative"}}, {{Path: "/", Root: root, Index: "../index.html"}},
		{{Path: "/x", Root: root}, {Path: "/x", Root: root}}, {{Path: "/../x", Root: root}}, {{Path: "/x", Root: root, CacheSeconds: -1}},
		{{Path: "/x", Root: root, Upstreams: []model.Upstream{{URL: "https://example.org"}}}},
		{{Path: "/x", Upstreams: []model.Upstream{{URL: "file:///bad"}}}}, {{Path: "/x"}},
	} {
		s.Routes = bad
		if err := ValidateSite(s); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

func TestStaticDataIsolation(t *testing.T) {
	parent := t.TempDir()
	data := filepath.Join(parent, "state")
	child := filepath.Join(data, "private")
	asset(t, child, "index.html", "private")
	alias := filepath.Join(t.TempDir(), "current")
	if err := os.Symlink(data, alias); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{parent, data, child, alias} {
		if root, err := staticRoot(dir, data); err == nil {
			root.Close()
			t.Fatal("state exposed", dir)
		}
	}
}

func TestRouteDLPExclusions(t *testing.T) {
	m, _ := setup(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "13812345678") }))
	defer origin.Close()
	s := siteFor(t, "")
	s.DLP = model.DLPConfig{Enabled: true, Action: "mask", DetectPhone: true, ExcludePaths: []string{"/api/public/"}}
	s.Routes = []model.PathRoute{{Path: "/api/", StripPrefix: true, Upstreams: []model.Upstream{{URL: origin.URL + "/backend/"}}}}
	load(t, m, s)
	for uri, want := range map[string]string{"/api/public/hello": "13812345678", "/api/private/hello": "138****5678"} {
		if _, got := fetchPath(t, s, "GET", uri, 200); got != want {
			t.Fatal(uri, got)
		}
	}
}
