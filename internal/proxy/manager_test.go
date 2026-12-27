package proxy

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mogate/internal/engine"
	"mogate/internal/model"
)

type testSink struct {
	events            chan model.AttackEvent
	requests, blocked atomic.Int64
}

func (s *testSink) Publish(e model.AttackEvent) { s.events <- e }
func (s *testSink) Record(_ string, blocked bool, _ time.Duration) {
	s.requests.Add(1)
	if blocked {
		s.blocked.Add(1)
	}
}

func setup(t *testing.T) (*Manager, *testSink) {
	t.Helper()
	p := engine.New()
	t.Cleanup(p.Close)
	s := &testSink{events: make(chan model.AttackEvent, 16)}
	m := New(p, s)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := m.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	})
	return m, s
}

func siteFor(t *testing.T, upstream string) model.Site {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return model.Site{ID: "one", Name: "Demo", Domains: []string{"app.local"}, ListenPort: l.Addr().(*net.TCPAddr).Port, Upstream: upstream, Mode: "protect", Enabled: true}
}

func load(t *testing.T, m *Manager, sites ...model.Site) {
	t.Helper()
	if err := m.Reload(sites); err != nil {
		t.Fatal(err)
	}
}

func request(t *testing.T, c *http.Client, s model.Site, host, path, body string) (*http.Response, string) {
	t.Helper()
	scheme := "http"
	if s.TLSEnabled {
		scheme = "https"
	}
	r, err := http.NewRequest("POST", fmt.Sprintf("%s://127.0.0.1:%d%s", scheme, s.ListenPort, path), strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Host = host
	r.Header.Set("Authorization", "Bearer private-value")
	r.Header.Set("Cookie", "session=private-value")
	r.Header.Set("X-Forwarded-For", "203.0.113.2")
	r.Header.Set("X-MoGate-Original-Path", "/untrusted")
	resp, err := c.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(b)
}

func TestRoutingAndAtomicReload(t *testing.T) {
	m, _ := setup(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-MoGate-Engine", "fake")
		w.Header().Set("X-MoGate-Event-ID", "fake")
		w.Header().Set("X-MoGate-Rule-ID", "fake")
		fmt.Fprint(w, r.URL.RequestURI(), " ", r.Header.Get("X-Forwarded-For"))
	}))
	defer up.Close()
	a := siteFor(t, up.URL+"/one")
	b := a
	b.ID, b.Domains, b.Upstream = "two", []string{"*.local"}, up.URL+"/two"
	load(t, m, a, b)
	for host, want := range map[string]string{"APP.local.:80": "/one/path?p=1", "www.app.local": "/two/path?p=1", "unmatched.example": ""} {
		resp, body := request(t, up.Client(), a, host, "/path?p=1", "")
		if want == "" {
			if resp.StatusCode != 404 {
				t.Fatal(resp.StatusCode)
			}
		} else if body != want+" 127.0.0.1" || resp.Header.Get("X-MoGate-Engine")+resp.Header.Get("X-MoGate-Event-ID")+resp.Header.Get("X-MoGate-Rule-ID") != "" {
			t.Fatal(body, resp.Header)
		}
	}
	conflict := b
	conflict.Domains = a.Domains
	if m.Reload([]model.Site{a, conflict}) == nil {
		t.Fatal("accepted duplicate host")
	}
	busy, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	conflict.ListenPort = busy.Addr().(*net.TCPAddr).Port
	if m.Reload([]model.Site{b, conflict}) == nil {
		t.Fatal("accepted occupied port")
	}
	if _, body := request(t, up.Client(), a, "app.local", "/still", ""); body != "/one/still 127.0.0.1" {
		t.Fatal(body)
	}
	b.Domains = []string{"*"}
	load(t, m, a, b)
	if _, body := request(t, up.Client(), a, "unmatched.example", "/fallback", ""); body != "/two/fallback 127.0.0.1" {
		t.Fatal(body)
	}
	load(t, m, b)
	if _, body := request(t, up.Client(), a, "app.local", "/latest", ""); body != "/two/latest 127.0.0.1" {
		t.Fatal(body)
	}
	other := siteFor(t, up.URL)
	load(t, m, b, other)
	if len(m.Ports()) != 2 {
		t.Fatal(m.Ports())
	}
	other.Enabled = false
	load(t, m, b, other)
	if !slices.Equal(m.Ports(), []int{a.ListenPort}) {
		t.Fatal(m.Ports())
	}
	load(t, m)
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", a.ListenPort))
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
}

func TestBlockObserveAndBypass(t *testing.T) {
	m, s := setup(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer private-value" {
			t.Error("authorization changed")
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusCreated)
		w.Write(body)
	}))
	defer up.Close()
	site := siteFor(t, up.URL)
	load(t, m, site)
	if err := m.pipeline.Reload(model.Policy{IPRules: []model.IPRule{{ID: "bad", IPCIDR: "127.0.0.0/8", ListType: "blacklist"}}}); err != nil {
		t.Fatal(err)
	}
	m.SetSettings(model.Settings{BlockPageTitle: "<Denied>", BlockPageHTML: "<h1>{{title}}</h1>"})
	payload := strings.Repeat("x", bodyLimit+3000)
	resp, body := request(t, up.Client(), site, "other", "/test?%74oken=private-value&keep=1", payload)
	if resp.StatusCode != 403 || !strings.Contains(body, "&lt;Denied&gt;") || resp.Header.Get("X-MoGate-Rule-ID") != "bad" || resp.Header.Get("X-MoGate-Engine") != "ipfilter" {
		t.Fatal(resp.StatusCode, body)
	}
	e := <-s.events
	if e.ID == "" || e.ID != resp.Header.Get("X-MoGate-Event-ID") || !strings.Contains(body, e.ID) || e.StatusCode != 403 || e.Action != "blocked" || e.ClientIP != "127.0.0.1" {
		t.Fatal("wrong block metadata")
	}
	if len(e.RequestBody) != bodyLimit || strings.Contains(e.RawRequest, "private-value") || !strings.Contains(e.RawRequest, "keep=1") || e.Headers["Authorization"] != "[redacted]" {
		t.Fatal("snapshot was unsafe or truncated incorrectly")
	}
	site.Mode = "observe"
	load(t, m, site)
	resp, body = request(t, up.Client(), site, "other", "/observe", payload)
	e = <-s.events
	if resp.StatusCode != 201 || body != payload || e.Action != "observed" || e.StatusCode != 201 || len(e.RequestBody) != bodyLimit {
		t.Fatalf("observe changed request or verdict: status=%d, len(body)=%d, action=%s, logged_status=%d logged_len=%d", resp.StatusCode, len(body), e.Action, e.StatusCode, len(e.RequestBody))
	}
	site.Mode = "bypass"
	load(t, m, site)
	resp, body = request(t, up.Client(), site, "other", "/bypass", "ok")
	if resp.StatusCode != 201 || body != "ok" || len(s.events) != 0 || s.requests.Load() != 3 || s.blocked.Load() != 1 {
		t.Fatal("bypass or counters incorrect")
	}
}

func TestEchoPinned(t *testing.T) {
	m, _ := setup(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.URL.RequestURI(), " ", r.Header.Get("X-MoGate-Original-Path"))
	}))
	defer up.Close()
	site := siteFor(t, up.URL+"/internal/echo")
	load(t, m, site)
	_, body := request(t, up.Client(), site, "other", "/%2e%2e/api/v1/health?q=test", "")
	if body != "/internal/echo?q=test /%2e%2e/api/v1/health" {
		t.Fatal(body)
	}
}

func TestLiveTLSSwitch(t *testing.T) {
	m, _ := setup(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.Header.Get("X-Forwarded-Proto")) }))
	defer up.Close()
	site := siteFor(t, up.URL)
	load(t, m, site)
	if _, body := request(t, up.Client(), site, "app.local", "/", ""); body != "http" {
		t.Fatal(body)
	}
	tlsServer := httptest.NewTLSServer(http.NotFoundHandler())
	defer tlsServer.Close()
	cert := tlsServer.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	site.TLSEnabled = true
	site.CertPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
	site.KeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	load(t, m, site)
	if _, body := request(t, tlsServer.Client(), site, "app.local", "/", ""); body != "https" {
		t.Fatal(body)
	}
	site.KeyPEM = ""
	if m.Reload([]model.Site{site}) == nil {
		t.Fatal("accepted invalid certificate")
	}
	if _, body := request(t, tlsServer.Client(), site, "app.local", "/", ""); body != "https" {
		t.Fatal(body)
	}
}

func TestRemovalDrainsInFlightRequest(t *testing.T) {
	m, _ := setup(t)
	started, release := make(chan struct{}), make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		io.WriteString(w, "done")
	}))
	defer up.Close()
	site := siteFor(t, up.URL)
	load(t, m, site)
	result := make(chan error, 1)
	go func() {
		resp, err := up.Client().Get(fmt.Sprintf("http://127.0.0.1:%d/", site.ListenPort))
		if err == nil {
			defer resp.Body.Close()
			body, readErr := io.ReadAll(resp.Body)
			if readErr != nil || string(body) != "done" {
				err = fmt.Errorf("in-flight response %q: %v", body, readErr)
			}
		}
		result <- err
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("upstream did not start")
	}
	err := m.Reload(nil)
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotRedactsAndReplays(t *testing.T) {
	for _, body := range []string{`{"password":"private-value"}`, "user=x&%70wd=private-value", "\x00private-value"} {
		r := httptest.NewRequest("POST", "/login?key=private-value", strings.NewReader(body))
		r.Header.Set("X-Api-Key", "private-value")
		e := model.AttackEvent{Method: r.Method, Host: r.Host}
		if err := snapshot(r, &e, true); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(e.RawRequest, "private-value") || e.RequestBody != "[redacted]" {
			t.Fatal("leaked sensitive input")
		}
		b, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil || string(b) != body {
			t.Fatal("redaction altered upstream request")
		}
	}
}

func TestCircularUpstream(t *testing.T) {
	m, _ := setup(t)
	site := siteFor(t, "")
	site.Upstream = fmt.Sprintf("http://127.0.0.1:%d", site.ListenPort)
	load(t, m, site)
	client := &http.Client{Timeout: 2 * time.Second}
	resp, _ := request(t, client, site, "app.local", "/", "")
	if resp.StatusCode != http.StatusLoopDetected {
		t.Fatal(resp.StatusCode)
	}
}

func TestLoopbackListener(t *testing.T) {
	p := engine.New()
	defer p.Close()
	m := NewLoopback(p, &testSink{})
	defer m.Shutdown(context.Background())
	s := siteFor(t, "http://127.0.0.1:1")
	load(t, m, s)
	if got := m.listeners[endpoint{port: s.ListenPort}].Addr().(*net.TCPAddr).IP.String(); got != "127.0.0.1" {
		t.Fatalf("bound %s", got)
	}
}
