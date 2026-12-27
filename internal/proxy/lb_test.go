package proxy

import (
	"fmt"
	"hash/fnv"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestMultiUpstreamAndForwardedIP(t *testing.T) {
	m, _ := setup(t)
	origin := func(name string) string {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.Header.Get("Cookie"), "__mogate_pow_pass") {
				t.Error("pass cookie leaked to origin")
			}
			fmt.Fprintf(w, "%s %s %s %s", name, r.URL.Path, r.Header.Get("X-Real-IP"), r.Header.Get("X-Forwarded-For"))
		}))
		t.Cleanup(server.Close)
		return server.URL + "/base"
	}
	s := siteFor(t, "http://ignored.example")
	s.Upstreams = []model.Upstream{{URL: origin("first")}, {URL: origin("second")}}
	load(t, m, s)
	for _, want := range []string{"first", "second", "first", "second"} {
		if _, got := request(t, http.DefaultClient, s, "app.local", "/path", ""); got != want+" /base/path 127.0.0.1 127.0.0.1" {
			t.Fatal("round robin:", got)
		}
	}

	s.LBStrategy = "ip_hash"
	if err := m.ReloadConfig([]model.Site{s}, model.Settings{RealIPMode: "xff"}, "data", nil); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.1", "2001:db8::1"} {
		req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/hash", s.ListenPort), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Forwarded-For", "203.0.113.13, "+ip+", ::1")
		req.Header.Set("Cookie", "app=1; __mogate_pow_pass=test; app2=2")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		h := fnv.New64a()
		h.Write([]byte(ip))
		want := []string{"first", "second"}[h.Sum64()%2] + " /base/hash " + ip + " " + ip
		if err != nil || string(body) != want {
			t.Fatalf("ip_hash %s: got %q want %q (%v)", ip, body, want, err)
		}
	}
}

func TestUpstreamValidationAndFallback(t *testing.T) {
	s := siteFor(t, "http://example.org")
	if r, err := compile(s, nil); err != nil || len(r.site.Upstreams) != 1 || r.site.Upstreams[0].URL != s.Upstream {
		t.Fatalf("legacy single upstream: %v", err)
	}
	s.Upstreams = []model.Upstream{{URL: "http://a.test", Weight: 2}, {URL: "http://b.test"}}
	r, err := compile(s, nil)
	if err != nil || r.site.Upstream != s.Upstreams[0].URL {
		t.Fatal("first upstream not synchronized", err)
	}
	r.pool.update(0, 0, "unhealthy")
	r.pool.update(1, 0, "unhealthy")
	for _, want := range []string{"a.test", "a.test", "b.test", "a.test"} {
		if host := r.pool.pick("192.0.2.2").target.Host; host != want {
			t.Fatalf("all-unhealthy fallback got %s, want %s", host, want)
		}
	}
	for _, bad := range []func(*model.Site){
		func(s *model.Site) { s.Upstreams[1].URL = "ftp://bad" },
		func(s *model.Site) { s.Upstreams[1].URL = "https://user:pass@example.org" },
		func(s *model.Site) { s.Upstreams[1].URL = "https://example.org:65536" },
		func(s *model.Site) { s.Upstreams[1].Weight = -2 },
		func(s *model.Site) { s.LBStrategy = "random" },
		func(s *model.Site) { s.HealthCheck.Path = "//example.org" },
		func(s *model.Site) { s.HealthCheck.Path = "http://unexpected.example" },
		func(s *model.Site) { s.HealthCheck.IntervalSec = -1 },
		func(s *model.Site) { s.HealthCheck.TimeoutSec = -1 },
	} {
		invalid := s
		model.NormalizeSite(&invalid)
		bad(&invalid)
		if err := ValidateSite(invalid); err == nil {
			t.Fatal("invalid upstream accepted", invalid)
		}
	}
}

func TestActiveHealthFailoverAndRecovery(t *testing.T) {
	m, _ := setup(t)
	var recovered atomic.Bool
	origin := func(name string) string {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.RequestURI() == "/base/ready?full=1" {
				if name == "a" && !recovered.Load() {
					w.WriteHeader(http.StatusServiceUnavailable)
				}
				return
			}
			io.WriteString(w, name)
		}))
		t.Cleanup(server.Close)
		return server.URL + "/base/"
	}
	s := siteFor(t, "")
	s.Upstreams = []model.Upstream{{URL: origin("a")}, {URL: origin("b")}}
	s.HealthCheck = model.HealthCheckConfig{Enabled: true, Path: "/ready?full=1", IntervalSec: 1, TimeoutSec: 1}
	load(t, m, s)
	waitForHealth := func(want bool) {
		t.Helper()
		var stats []model.Upstream
		for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); {
			stats = m.UpstreamStats(s)
			if len(stats) == 2 && stats[0].Healthy == want && stats[1].Healthy && stats[0].LatencyMS > 0 && stats[1].LatencyMS > 0 {
				if want != (stats[0].LastError == "") || !want && !strings.Contains(stats[0].LastError, "503") {
					t.Fatal("unexpected health error", stats)
				}
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("health did not converge", stats)
	}
	waitForHealth(false)
	s.Name = "metadata change"
	load(t, m, s)
	for range 4 {
		if _, got := request(t, http.DefaultClient, s, "app.local", "/request", ""); got != "b" {
			t.Fatal("forwarded to unhealthy upstream:", got)
		}
	}
	recovered.Store(true)
	waitForHealth(true)
	for _, want := range []string{"a", "b"} {
		if _, got := request(t, http.DefaultClient, s, "app.local", "/request", ""); got != want {
			t.Fatal("recovered upstream did not rejoin:", got)
		}
	}
	load(t, m)
	if len(m.monitors) != 0 {
		t.Fatal("probe retained after site removal")
	}
}

func TestHealthRemovalCancelsProbe(t *testing.T) {
	m, _ := setup(t)
	started, canceled := make(chan struct{}), make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
		close(canceled)
	}))
	defer up.CloseClientConnections()
	t.Cleanup(up.Close)
	s := siteFor(t, up.URL)
	s.HealthCheck = model.HealthCheckConfig{Enabled: true, TimeoutSec: 30}
	load(t, m, s)
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("no initial health probe")
	}
	load(t, m)
	select {
	case <-canceled:
	case <-time.After(3 * time.Second):
		t.Fatal("stale probe still running")
	}
}
