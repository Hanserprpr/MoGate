package proxy

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"mogate/internal/model"
)

func localOrigin(t *testing.T, fn http.HandlerFunc) string {
	t.Helper()
	server := httptest.NewServer(fn)
	t.Cleanup(server.Close)
	return server.URL
}

func TestWebSelectionAndTemplates(t *testing.T) {
	m, _ := setup(t)
	origin := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Internal", "hide")
		fmt.Fprint(w, r.Host, " ", r.URL.RequestURI(), " ", r.Header.Get("X-Tier"), " ", r.Header.Get("X-Trace"))
	})
	site := siteFor(t, origin)
	site.Web = &model.WebConfig{
		HTTPPolicy: model.HTTPPolicy{
			RequestHeaders:  []model.HeaderRule{{Name: "Host", Value: "$host"}, {Name: "X-Tier", Value: "$tier"}, {Name: "X-Trace", Value: "$request_id"}},
			ResponseHeaders: []model.HeaderRule{{Name: "X-Test", Value: "$request_id"}, {Name: "X-Internal", Op: "remove"}},
			Rewrites:        []model.Rewrite{{Pattern: "^/legacy/(.*)", Replacement: "/api/$1"}, {Pattern: "^/old/(.*)", Replacement: "https://new.example/$1", Code: 308}},
		},
		Modules: []string{"request_id", "deny_trace"},
		Maps:    []model.VariableMap{{Name: "tier", Source: "$http_x_tenant", Default: "free", Cases: []model.MapCase{{Match: "^pro-([0-9]+)$", Regex: true, Value: "premium-$1"}}}},
	}
	nodes := []model.Upstream{{URL: origin}}
	site.Routes = []model.PathRoute{
		{Path: "/api/", Upstreams: nodes, StripPrefix: true},
		{Path: "/api/", When: []model.RouteCondition{{Source: "$arg_preview", Op: "eq", Value: "yes"}}, Redirect: &model.Redirect{Location: "/preview", Code: 302}},
		{Path: "/api/stable/", Priority: true, Redirect: &model.Redirect{Location: "/p", Code: 301}},
		{Path: "/api/stable/info", Exact: true, Redirect: &model.Redirect{Location: "/e", Code: 307}},
		{Path: "^/api/(.+)/INFO$", Regex: true, IgnoreCase: true, Redirect: &model.Redirect{Location: "/first/$1", Code: 308}},
		{Path: "info$", Regex: true, Redirect: &model.Redirect{Location: "/second", Code: 302}},
		{Path: "/other/", Upstreams: nodes, Policy: &model.HTTPPolicy{Rewrites: []model.Rewrite{{Pattern: "^/other/(.*)", Replacement: "/next/$1"}}}},
	}
	load(t, m, site)
	for _, tc := range []struct {
		path, location string
		code           int
	}{
		{"/api/stable/info", "/e", 307}, {"/api/stable/abc/info", "/p", 301}, {"/api/one/info", "/first/one", 308},
		{"/misc/info", "/second", 302}, {"/api/foo?preview=yes", "/preview", 302}, {"/old/file?x=1", "https://new.example/file?x=1", 308},
	} {
		h, _ := fetchPath(t, site, "GET", tc.path, tc.code)
		if h.Get("Location") != tc.location {
			t.Errorf("wrong location %s: %v", tc.path, h)
		}
	}
	for path, want := range map[string]string{"/legacy/a?q=x": "/a?q=x", "/other/123": "/next/123", "/api/%E4%B8%AD%E6%96%87": "/%E4%B8%AD%E6%96%87"} {
		h, body := fetchPath(t, site, "GET", path, 200, "X-Tenant", "pro-25")
		id := h.Get("X-Test")
		if id == "" || id != h.Get("X-Request-ID") || h.Get("X-Internal") != "" || body != "app.local "+want+" premium-25 "+id {
			t.Fatal(h, body)
		}
	}
	fetchPath(t, site, "TRACE", "/", 405)
}

func TestWebCorsAuthAndErrors(t *testing.T) {
	m, _ := setup(t)
	var authCalls atomic.Int32
	auth := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		authCalls.Add(1)
		if r.Header.Get("Cookie") != "" || r.Header.Get("X-Original-URI") == "" {
			t.Error("unexpected auth metadata")
		}
		if r.Header.Get("Authorization") != "Bearer valid" {
			w.Header().Set("WWW-Authenticate", "Bearer")
			w.WriteHeader(401)
			return
		}
		w.Header().Set("X-User", "alice")
	})
	site := siteFor(t, localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/error") {
			http.Error(w, "debug info", 503)
			return
		}
		fmt.Fprint(w, r.Header.Get("X-User")+"|"+r.Header.Get("X-Role"))
	}))
	site.Web = &model.WebConfig{HTTPPolicy: model.HTTPPolicy{
		CORS:       &model.CORSConfig{Origins: []string{"https://frontend.test"}, Credentials: true, Headers: []string{"Authorization"}},
		Auth:       &model.ExternalAuth{URL: auth, CopyHeaders: []string{"X-User", "X-Role"}},
		ErrorPages: []model.ErrorPage{{Code: 503, HTML: "maintenance {{status}} {{uri}}"}}}}
	load(t, m, site)
	good := "https://frontend.test"
	h, _ := fetchPath(t, site, "OPTIONS", "/foo", 204, "Origin", good, "Access-Control-Request-Method", "GET", "Access-Control-Request-Headers", "authorization")
	if authCalls.Load() != 0 || h.Get("Access-Control-Allow-Origin") != good || h.Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatal(h)
	}
	fetchPath(t, site, "OPTIONS", "/foo", 403, "Origin", "https://other.test", "Access-Control-Request-Method", "GET")
	h, _ = fetchPath(t, site, "GET", "/foo", 401, "Origin", good)
	if h.Get("WWW-Authenticate") != "Bearer" || h.Get("Access-Control-Allow-Origin") != good {
		t.Fatal(h)
	}
	h, body := fetchPath(t, site, "GET", "/foo", 200, "Authorization", "Bearer valid", "Origin", good, "X-Role", "admin", "X-User", "bob", "Cookie", "__mogate_pow_pass=test")
	if body != "alice|" || h.Get("Access-Control-Allow-Origin") != good {
		t.Fatal(body, h)
	}
	h, _ = fetchPath(t, site, "GET", "/foo", 200, "Origin", good, "Access-Control-Request-Method", "POST", "Authorization", "Bearer valid")
	if h.Get("Access-Control-Allow-Origin") != good {
		t.Fatal("request-method header on actual request suppressed CORS")
	}
	h, body = fetchPath(t, site, "GET", "/error", 503, "Authorization", "Bearer valid")
	if body != "maintenance 503 /error" || h.Get("Cache-Control") != "no-store" {
		t.Fatal(body, h)
	}
}

func TestWebCachingCompressionAndPurge(t *testing.T) {
	m, _ := setup(t)
	var hits atomic.Int32
	site := siteFor(t, localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/public":
			w.Header().Set("Connection", "keep-alive")
			w.Header().Set("Keep-Alive", "timeout=5")
		case "/custom":
			w.Header().Set("Connection", "Foo")
		case "/private":
			w.Header().Set("Cache-Control", "private")
		case "/cookie":
			w.Header().Set("Set-Cookie", "session=test")
		case "/vary":
			w.Header().Set("Vary", "X-Tenant")
		case "/expired":
			w.Header().Set("Cache-Control", "max-age=0")
		}
		fmt.Fprintf(w, `{"request":%d}`, hits.Add(1))
	}))
	site.Web = &model.WebConfig{HTTPPolicy: model.HTTPPolicy{
		Cache:       &model.ProxyCache{TTL: 60, Key: "$http_x_tenant", MaxMB: 1},
		Compression: &model.Compression{Gzip: true, Brotli: true, MinBytes: 2},
	}}
	load(t, m, site)
	for _, enc := range []string{"gzip", "br"} {
		h, body := fetchPath(t, site, "GET", "/public?a=1", 200, "Accept-Encoding", enc)
		if h.Get("X-MoGate-Cache") != "MISS" || h.Get("Content-Encoding") != enc {
			t.Fatal(h, body)
		}
		var rd io.Reader = brotli.NewReader(strings.NewReader(body))
		if enc == "gzip" {
			z, err := gzip.NewReader(strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			rd = z
		}
		b, err := io.ReadAll(rd)
		if err != nil || !bytes.Contains(b, []byte("request")) {
			t.Fatal(err, string(b))
		}
		h, b2 := fetchPath(t, site, "GET", "/public?a=1", 200, "Accept-Encoding", enc)
		if h.Get("X-MoGate-Cache") != "HIT" || b2 != body || h.Get("Keep-Alive") != "" {
			t.Fatal(h)
		}
	}
	if stats := m.SiteCache(site.ID, false); stats.Hits != 2 || stats.Entries != 2 || stats.Bytes <= 0 {
		t.Fatalf("%+v", stats)
	}
	for _, path := range []string{"/private", "/cookie", "/vary", "/expired", "/custom"} {
		_, a := fetchPath(t, site, "GET", path, 200)
		_, b := fetchPath(t, site, "GET", path, 200)
		if a == b {
			t.Error("cached non-shared response", path)
		}
	}
	for _, key := range []string{"Cookie", "Authorization", "Range", "If-None-Match"} {
		h, _ := fetchPath(t, site, "GET", "/public?a=1", 200, key, "value")
		if h.Get("X-MoGate-Cache") != "BYPASS" {
			t.Error(key, h)
		}
	}
	m.SiteCache(site.ID, true)
	if stats := m.SiteCache(site.ID, false); stats != (CacheStats{}) {
		t.Fatal(stats)
	}
}

func TestWebRetriesStandbyAndSticky(t *testing.T) {
	m, _ := setup(t)
	var main, spare atomic.Int32
	failing := localOrigin(t, func(w http.ResponseWriter, r *http.Request) { main.Add(1); http.Error(w, "unavailable", 503) })
	other := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		spare.Add(1)
		if strings.Contains(r.Header.Get("Cookie"), "__mogate_affinity") {
			t.Error("affinity cookie leaked")
		}
		fmt.Fprint(w, r.URL.RequestURI())
	})
	site := siteFor(t, "")
	site.Routes = []model.PathRoute{{Path: "/api/", StripPrefix: true, Upstreams: []model.Upstream{{URL: failing}, {URL: other + "/v1/", Backup: true}}}}
	site.Web = &model.WebConfig{HTTPPolicy: model.HTTPPolicy{Proxy: model.ProxyOptions{Retries: new(1), Buffering: "on", ReadTimeoutSec: 1, SendTimeoutSec: 2}}}
	load(t, m, site)
	_, body := fetchPath(t, site, "GET", "/api/test?a=1", 200)
	if body != "/v1/test?a=1" || main.Load() != 1 || spare.Load() != 1 {
		t.Fatal(body, main.Load(), spare.Load())
	}
	fetchPath(t, site, "POST", "/api/test", 503)
	if spare.Load() != 1 {
		t.Fatal("replayed non-idempotent method")
	}
	site.Routes[0].Policy = &model.HTTPPolicy{Proxy: model.ProxyOptions{Retries: new(0)}}
	load(t, m, site)
	fetchPath(t, site, "GET", "/api/no-retry", 503)
	if spare.Load() != 1 {
		t.Fatal("zero retry override ignored")
	}
	site.Routes[0].Policy = nil
	site.LBStrategy = "sticky"
	site.Routes[0].Upstreams = []model.Upstream{{URL: other + "/first/"}, {URL: other + "/second/"}}
	load(t, m, site)
	h, want := fetchPath(t, site, "GET", "/api/hash", 200)
	cookie, _, _ := strings.Cut(h.Get("Set-Cookie"), ";")
	if !strings.HasPrefix(cookie, "__mogate_affinity_") {
		t.Fatal(h)
	}
	for range 3 {
		_, got := fetchPath(t, site, "GET", "/api/hash", 200, "Cookie", cookie)
		if got != want {
			t.Fatal(got, want)
		}
	}
	site.LBStrategy = "least_conn"
	load(t, m, site)
	pool := (*m.routes.Load())[endpoint{port: site.ListenPort}].only.paths[0].pool
	pool.all.nodes[0].active.Add(2)
	for range 3 {
		_, body := fetchPath(t, site, "GET", "/api/x", 200)
		if body != "/second/x" {
			t.Fatal(body)
		}
	}
	if pool.all.nodes[1].active.Load() != 0 {
		t.Fatal("in-flight slot leaked")
	}
}

func TestWebBodySizeAndSSE(t *testing.T) {
	m, _ := setup(t)
	var calls atomic.Int32
	release := make(chan struct{})
	up := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path == "/sse" {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: ok\n\n")
			w.(http.Flusher).Flush()
			select {
			case <-release:
			case <-time.After(3 * time.Second):
			}
			return
		}
		io.Copy(w, r.Body)
	})
	site := siteFor(t, up)
	site.Routes = []model.PathRoute{{Path: "/upload", Exact: true, Upstreams: []model.Upstream{{URL: up}}, Policy: &model.HTTPPolicy{Proxy: model.ProxyOptions{MaxBodyBytes: 4, RequestBuffering: "on"}}}}
	site.Web = &model.WebConfig{HTTPPolicy: model.HTTPPolicy{Proxy: model.ProxyOptions{Buffering: "on", ReadTimeoutSec: 2}, Compression: &model.Compression{Gzip: true}}}
	load(t, m, site)
	resp, b := request(t, http.DefaultClient, site, "app.local", "/upload", "abcd")
	if resp.StatusCode != 200 || b != "abcd" {
		t.Fatal(resp.StatusCode, b)
	}
	resp, _ = request(t, http.DefaultClient, site, "app.local", "/upload", "abcde")
	if resp.StatusCode != 413 {
		t.Fatal(resp.StatusCode)
	}
	base := fmt.Sprintf("http://127.0.0.1:%d", site.ListenPort)
	resp, err := http.Post(base+"/upload", "text/plain", io.NopCloser(strings.NewReader("abcde")))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 413 || calls.Load() != 1 {
		t.Fatal(resp.StatusCode, calls.Load())
	}
	start := time.Now()
	defer close(release)
	resp, err = http.Get(base + "/sse")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data := make([]byte, 10)
	if _, err := io.ReadFull(resp.Body, data); err != nil || string(data) != "data: ok\n\n" || time.Since(start) > time.Second || resp.Uncompressed {
		t.Fatal(string(data), err, time.Since(start))
	}
}

func TestWebOriginTLS(t *testing.T) {
	m, _ := setup(t)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.TLS.ServerName) }))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	server.StartTLS()
	defer server.Close()
	cert := server.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	site := siteFor(t, server.URL)
	site.Web = &model.WebConfig{OriginTLS: model.OriginTLS{CAPEM: certPEM, CertPEM: certPEM, KeyPEM: keyPEM, ServerName: "example.com"}}
	load(t, m, site)
	_, body := fetchPath(t, site, "GET", "/", 200)
	if body != "example.com" {
		t.Fatal(body)
	}
	site.Web.OriginTLS.KeyPEM = "invalid"
	if err := m.Reload([]model.Site{site}); err == nil {
		t.Fatal("invalid key accepted")
	}
	fetchPath(t, site, "GET", "/", 200)
}

func TestWebRewriteEscapesAndEffectiveVariables(t *testing.T) {
	m, _ := setup(t)
	site := siteFor(t, localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s|%s|%s|%s|%s", r.URL.RequestURI(), r.Header.Get("X-Original"), r.Header.Get("X-Effective"), r.Header.Get("Cookie"), r.Header.Get("X-Arg"))
	}))
	site.Web = &model.WebConfig{HTTPPolicy: model.HTTPPolicy{
		Rewrites: []model.Rewrite{
			{Pattern: "^/from/(.*)$", Replacement: "/to/$1?term=$1"},
			{Pattern: "^/old/(.*)$", Replacement: "https://new.example/$1", Code: 307},
		},
		RequestHeaders: []model.HeaderRule{
			{Name: "X-Original", Value: "$request_uri"},
			{Name: "X-Effective", Value: "$uri"},
			{Name: "Cookie", Value: "$http_cookie"},
			{Name: "X-Arg", Value: "$arg_term"},
		},
	}}
	site.Routes = []model.PathRoute{
		{Path: "/to/", When: []model.RouteCondition{{Source: "$arg_term", Op: "eq", Value: "a?b#c d"}}, Upstreams: []model.Upstream{{URL: site.Upstream}}},
		{Path: "/to/", Status: 404},
	}
	load(t, m, site)
	path := "/from/a%3Fb%23c%20d?term=before"
	_, body := fetchPath(t, site, "GET", path, 200, "Cookie", "session=app; __mogate_site_auth_1=hidden; __mogate_affinity_1=keep")
	if body != "/to/a%3Fb%23c%20d?term=a%3Fb%23c+d|"+path+"|/to/a?b#c d|session=app|a?b#c d" {
		t.Fatal(body)
	}
	h, _ := fetchPath(t, site, "GET", "/old/a%3Fb%23c%20d?term=before", 307)
	if h.Get("Location") != "https://new.example/a%3Fb%23c%20d?term=before" {
		t.Fatal(h)
	}
}

func TestWebUpstreamTimeoutAndRate(t *testing.T) {
	m, _ := setup(t)
	up := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/download":
			io.WriteString(w, strings.Repeat("d", 2048))
			return
		case "/body":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
		}
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
			http.Error(w, "slow", 500)
		}
	})
	site := siteFor(t, up)
	site.Web = &model.WebConfig{HTTPPolicy: model.HTTPPolicy{
		Proxy:      model.ProxyOptions{ReadTimeoutSec: 1, SendTimeoutSec: 2, Buffering: "on", BufferKB: 4, LimitRateKB: 4, LimitAfterKB: 1},
		ErrorPages: []model.ErrorPage{{Code: 504, HTML: "timeout"}},
	}}
	load(t, m, site)
	for _, path := range []string{"/header", "/body"} {
		_, body := fetchPath(t, site, "GET", path, 504)
		if body != "timeout" {
			t.Fatal(path, body)
		}
	}
	start := time.Now()
	_, body := fetchPath(t, site, "GET", "/download", 200)
	if len(body) != 2048 || time.Since(start) < 230*time.Millisecond {
		t.Fatal(len(body), time.Since(start))
	}
}

func TestWebLargeBufferedUpload(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	t.Setenv("TMP", dir)
	t.Setenv("TEMP", dir)
	s := &requestState{policy: &compiledPolicy{HTTPPolicy: model.HTTPPolicy{Proxy: model.ProxyOptions{RequestBuffering: "on", MaxBodyBytes: 512 << 10}}}}
	for _, size := range []int{256 << 10, (256 << 10) + 5, (512 << 10) + 1} {
		data := bytes.Repeat([]byte("b"), size)
		r := httptest.NewRequest("POST", "http://test.local/data", io.NopCloser(bytes.NewReader(data)))
		cleanup, status := prepareBody(r, s)
		if size > 512<<10 {
			if status != 413 {
				t.Fatal(status)
			}
		} else {
			got, err := io.ReadAll(r.Body)
			if status != 0 || err != nil || !bytes.Equal(got, data) || r.ContentLength != int64(size) || len(r.TransferEncoding) != 0 {
				t.Fatal(size, status, r.ContentLength, err)
			}
		}
		r.Body.Close()
		if size > 256<<10 && cleanup == nil {
			t.Fatal("expected temporary upload file")
		}
		if cleanup != nil {
			cleanup()
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatal("upload files not reclaimed", entries, err)
		}
	}
}

func TestRegisteredWebModule(t *testing.T) {
	const name = "test_site_filter"
	if err := RegisterHTTPModule(name, func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("X-Request-ID") == "" {
			http.Error(w, "wrong order", 500)
			return false
		}
		if r.URL.Path == "/deny" {
			http.Error(w, "denied", 403)
			return false
		}
		r.Header.Set("X-From-Module", "ok")
		return true
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { moduleRegistry.Lock(); delete(moduleRegistry.items, name); moduleRegistry.Unlock() })
	if err := RegisterHTTPModule(name, func(http.ResponseWriter, *http.Request) bool { return true }); err == nil {
		t.Fatal("module replaced")
	}
	m, _ := setup(t)
	var count atomic.Int32
	site := siteFor(t, localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		fmt.Fprint(w, r.Header.Get("X-From-Module"))
	}))
	site.Web = &model.WebConfig{Modules: []string{"request_id", name}}
	load(t, m, site)
	fetchPath(t, site, "GET", "/deny", 403)
	if _, body := fetchPath(t, site, "GET", "/pass", 200); body != "ok" || count.Load() != 1 {
		t.Fatal(body, count.Load())
	}
	site.Web.Modules = []string{"not_linked"}
	if err := m.Reload([]model.Site{site}); err == nil {
		t.Fatal("loaded unknown module")
	}
	fetchPath(t, site, "GET", "/deny", 403)
}

func TestRemoveOriginHeadersAndTrailers(t *testing.T) {
	m, _ := setup(t)
	origin := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Error(err)
		}
		for _, name := range []string{"X-Origin-Verify", "User-Agent"} {
			if _, ok := r.Header[name]; ok {
				t.Errorf("unexpected upstream header %s", name)
			}
			if _, ok := r.Trailer[name]; ok {
				t.Errorf("unexpected upstream trailer %s", name)
			}
		}
		fmt.Fprint(w, "ok")
	})
	s := siteFor(t, origin)
	s.Web = &model.WebConfig{HTTPPolicy: model.HTTPPolicy{
		RequestHeaders: []model.HeaderRule{{Name: "user-agent", Op: "remove"}, {Name: "x-origin-verify", Op: "remove"}},
	}}
	load(t, m, s)
	req, err := http.NewRequest("POST", fmt.Sprintf("http://127.0.0.1:%d/upload", s.ListenPort), io.NopCloser(strings.NewReader("data")))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = s.Domains[0]
	req.Header.Add("X-Origin-Verify", "header")
	req.Trailer = http.Header{"X-Origin-Verify": {"trailer"}}
	client := http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if body, err := io.ReadAll(resp.Body); err != nil || resp.StatusCode != 200 || string(body) != "ok" {
		t.Fatal(resp.StatusCode, err)
	}
}

func TestWebAutoSlash(t *testing.T) {
	m, _ := setup(t)
	origin := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.URL.RequestURI())
	})
	s := siteFor(t, origin)
	nodes := []model.Upstream{{URL: origin}}
	s.Routes = []model.PathRoute{
		{Path: "/api/", AutoSlash: true, Upstreams: nodes, When: []model.RouteCondition{{Source: "$arg_tenant", Op: "eq", Value: "A"}}},
		{Path: "/legacy/", Upstreams: nodes},
		{Path: "/submit/", AutoSlash: true, AutoSlashCode: 308, Upstreams: nodes},
		{Path: "/exact/", AutoSlash: true, Upstreams: nodes},
		{Path: "/exact", Exact: true, Status: 410},
		{Path: "^/api$", Regex: true, Status: 404},
	}
	load(t, m, s)
	if h, _ := fetchPath(t, s, "GET", "/api?tenant=A&q=a%2Bb", 301); h.Get("Location") != "/api/?tenant=A&q=a%2Bb" {
		t.Fatal(h)
	}
	for _, method := range []string{"GET", "HEAD", "POST", "PUT"} {
		h, _ := fetchPath(t, s, method, "/submit?q=a%2Bb&n=2", 308)
		if h.Get("Location") != "/submit/?q=a%2Bb&n=2" {
			t.Fatal(method, h)
		}
	}
	fetchPath(t, s, "GET", "/api?tenant=B", 404)
	fetchPath(t, s, "GET", "/exact", 410)
	for _, path := range []string{"/legacy", "/api/?tenant=A", "/apix"} {
		if _, got := fetchPath(t, s, "GET", path, 200); got != path {
			t.Fatal(path, got)
		}
	}
	for _, invalid := range []model.PathRoute{
		{Path: "/", Upstreams: nodes}, {Path: "/api", Upstreams: nodes},
		{Path: "/api/", Exact: true, Upstreams: nodes}, {Path: "/api/", Regex: true, Upstreams: nodes},
		{Path: "/api/", Root: "/www"}, {Path: "/api/", IgnoreCase: true, Upstreams: nodes},
	} {
		invalid.AutoSlash = true
		if err := model.ValidateRoutes([]model.PathRoute{invalid}); err == nil {
			t.Errorf("accepted invalid slash redirect for %+v", invalid)
		}
	}
}

func TestWebRetryKeepsSanitizedQuery(t *testing.T) {
	m, _ := setup(t)
	upstream := func(expect string, status int) string {
		return localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
			if got := r.URL.RequestURI(); got != expect {
				t.Errorf("got %q, want %q", got, expect)
			}
			w.WriteHeader(status)
			fmt.Fprint(w, r.URL.RequestURI())
		})
	}
	const cleaned = "a=one&b=a%2Bb"
	primary := upstream("/first/order?node=one&"+cleaned, 503)
	backup := upstream("/second/order?node=two&"+cleaned, 200)
	site := siteFor(t, "")
	site.Routes = []model.PathRoute{{Path: "/api/", StripPrefix: true, Upstreams: []model.Upstream{
		{URL: primary + "/first/?node=one"},
		{URL: backup + "/second/?node=two", Backup: true},
	}}}
	site.Web = &model.WebConfig{HTTPPolicy: model.HTTPPolicy{Proxy: model.ProxyOptions{Retries: new(1)}}}
	load(t, m, site)
	_, body := fetchPath(t, site, "GET", "/api/order?b=a%2Bb&invalid=one;two&a=one", 200)
	if body != "/second/order?node=two&"+cleaned {
		t.Fatal(body)
	}
}

func TestSiteBodyLimitAndOriginHeaders(t *testing.T) {
	m, _ := setup(t)
	var calls atomic.Int32
	payload := strings.Repeat(" ", (1<<20)+15) + `{"description":"` + strings.Repeat("a", 150000) + `"}`
	origin := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, err := io.ReadAll(r.Body)
		if err != nil || string(b) != payload || r.Host != "app.local" || r.URL.RequestURI() != "/save?q=1" || len(r.Header.Values("X-Origin-Verify")) != 0 {
			t.Errorf("origin got %s %s, %d bytes, error %v", r.Host, r.URL, len(b), err)
		}
		w.WriteHeader(204)
	})
	site := siteFor(t, origin)
	site.Engines = model.Engines{Coraza: true, Semantic: true}
	site.Web = &model.WebConfig{HTTPPolicy: model.HTTPPolicy{Proxy: model.ProxyOptions{MaxBodyBytes: 64 << 20}}}
	site.Routes = []model.PathRoute{{Path: "/api/", StripPrefix: true, Upstreams: []model.Upstream{{URL: origin + "/"}}, Policy: &model.HTTPPolicy{RequestHeaders: []model.HeaderRule{{Name: "X-Origin-Verify", Op: "remove"}, {Name: "Host", Op: "set", Value: "$host"}}}}}
	site.CRSOverride = model.CRSOverride{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5, BodyLimitKiB: 65536, NonFileLimitKiB: 65536}
	if err := m.pipeline.Reload(model.Policy{Sites: []model.Site{site}, Coraza: model.CorazaConfig{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5}, Semantic: model.DefaultSemanticConfig()}); err != nil {
		t.Fatal(err)
	}
	load(t, m, site)
	send := func(want int) {
		t.Helper()
		r, err := http.NewRequest("POST", fmt.Sprintf("http://127.0.0.1:%d/api/save?q=1", site.ListenPort), strings.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		r.Host = "APP.local:80"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "*/*")
		r.Header.Set("User-Agent", "Browser")
		r.Header.Set("X-Origin-Verify", "sample")
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("got %d, want %d", resp.StatusCode, want)
		}
	}
	send(204)
	site.Web.HTTPPolicy.Proxy.MaxBodyBytes = 1024
	load(t, m, site)
	send(413)
	if calls.Load() != 1 {
		t.Fatalf("origin received %d calls", calls.Load())
	}
}

// Unknown-length requests reserve the configured ceiling once they exceed
// 1 MiB. Keep one in flight to exercise both policies without a large fixture.
func TestLargeBodyReplayBudget(t *testing.T) {
	m, sink := setup(t)
	entered, release := make(chan struct{}), make(chan struct{})
	payload := strings.Repeat(" ", 1<<20) + "{}"
	origin := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			close(entered)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		b, err := io.ReadAll(r.Body)
		if err != nil || string(b) != payload {
			t.Errorf("origin received %d bytes: %v", len(b), err)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	protected := siteFor(t, origin)
	protected.Engines.Coraza = true
	protected.CRSOverride = model.CRSOverride{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5, BodyLimitKiB: 65536, NonFileLimitKiB: 65536}
	observed := protected
	observed.ID, observed.Mode, observed.Domains = "observe", "observe", []string{"audit.local"}
	sites := []model.Site{protected, observed}
	if err := m.pipeline.Reload(model.Policy{Sites: sites, Coraza: model.CorazaConfig{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5}}); err != nil {
		t.Fatal(err)
	}
	load(t, m, sites...)
	client := http.Client{Timeout: 15 * time.Second}
	send := func(host, path string) int {
		r, err := http.NewRequest("POST", fmt.Sprintf("http://127.0.0.1:%d%s", protected.ListenPort, path), io.NopCloser(strings.NewReader(payload)))
		if err != nil {
			t.Error(err)
			return -1
		}
		r.Host = host
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("User-Agent", "Browser")
		r.Header.Set("Accept", "*/*")
		resp, err := client.Do(r)
		if err != nil {
			t.Error(err)
			return -1
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	done := make(chan int, 1)
	go func() { done <- send("app.local", "/slow") }()
	func() {
		defer close(release)
		select {
		case <-entered:
		case code := <-done:
			t.Fatalf("slow request ended early: %d", code)
		case <-time.After(10 * time.Second):
			t.Fatal("origin not reached")
		}
		if code := send("app.local", "/busy"); code != 503 {
			t.Errorf("protect: %d", code)
		}
		if code := send("audit.local", "/observe"); code != 204 {
			t.Errorf("observe: %d", code)
		}
	}()
	if code := <-done; code != 204 {
		t.Fatalf("slow: %d", code)
	}
	if code := send("app.local", "/after"); code != 204 {
		t.Fatalf("budget not released: %d", code)
	}
	select {
	case e := <-sink.events:
		t.Errorf("unexpected attack event: %+v", e)
	default:
	}
}
