package proxy

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestRuntimeStatusHTTP(t *testing.T) {
	m, _ := setup(t)
	s := siteFor(t, "http://app.example/base?secret=yes")
	s.ListenAddresses = []string{"127.0.0.1"}
	off := s
	off.Enabled, off.ID, off.Domains = false, "two", []string{"other.local"}
	load(t, m, s, off)
	status := m.RuntimeStatus(s)
	want := ListenerStatus{endpoint{"127.0.0.1", s.ListenPort}.String(), "http", true}
	if !status.Enabled || len(status.Listeners) != 1 || status.Listeners[0] != want ||
		len(status.Origins) != 1 || status.Origins[0].Healthy != nil || status.Origins[0].URL != "http://app.example/base" {
		t.Fatalf("unexpected report %+v", status)
	}
	if v := m.RuntimeStatus(off); v.Enabled || v.Listeners[0].Listening || len(v.Origins) != 0 {
		t.Fatal("disabled site inherited another site's listener", v)
	}
	off.Enabled = true
	if m.RuntimeStatus(off).Listeners[0].Listening {
		t.Fatal("unapplied host shown as listening")
	}
	load(t, m, off)
	if m.RuntimeStatus(s).Listeners[0].Listening || !m.RuntimeStatus(off).Listeners[0].Listening {
		t.Fatal("reload did not switch listener ownership")
	}
}

func TestRuntimeStatusTLS(t *testing.T) {
	m, _ := setup(t)
	m.bindHost = "127.0.0.1"
	s := siteFor(t, "http://app.example")
	s.TLSEnabled, s.ForceHTTPS, s.HTTP3Enabled = true, true, true
	pair, _ := makeCachedPair(t, "app.local", time.Now().Add(time.Hour))
	s.CertPEM, s.KeyPEM = string(pair), string(pair)
	s.Web = &model.WebConfig{RedirectPort: siteFor(t, "").ListenPort}
	load(t, m, s)
	v := m.RuntimeStatus(s)
	if len(v.Listeners) != 3 {
		t.Fatal(v)
	}
	for i, proto := range []string{"https", "h3", "http"} {
		l := v.Listeners[i]
		if !l.Listening || l.Protocol != proto || !strings.HasPrefix(l.Address, "127.0.0.1:") {
			t.Fatal(l)
		}
	}
}

func TestRuntimeStatusProbe(t *testing.T) {
	m, _ := setup(t)
	ok := localOrigin(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	bad := localOrigin(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) })
	s := siteFor(t, ok)
	s.Routes = []model.PathRoute{{Path: "/api/", Upstreams: []model.Upstream{{URL: bad}}}}
	s.HealthCheck.Enabled = true
	load(t, m, s)
	for until := time.Now().Add(4 * time.Second); time.Now().Before(until); {
		v := m.RuntimeStatus(s)
		if len(v.Origins) != 2 {
			t.Fatal(v)
		}
		a, b := v.Origins[0], v.Origins[1]
		if a.Healthy != nil && b.Healthy != nil {
			if !*a.Healthy || *b.Healthy || b.Path != "/api/" || b.URL != bad || a.URL != ok || !strings.Contains(b.LastError, "503") {
				t.Fatal(v)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("probes never finished")
}

func TestRuntimeStatusStreams(t *testing.T) {
	for _, proto := range []string{"tcp", "udp"} {
		t.Run(proto, func(t *testing.T) {
			m, _ := setup(t)
			m.bindHost = "127.0.0.1"
			s := siteFor(t, "")
			s.Stream = &model.StreamConfig{Protocol: proto, Target: "127.0.0.1:9000"}
			load(t, m, s)
			v := m.RuntimeStatus(s)
			if len(v.Listeners) != 1 || !v.Listeners[0].Listening || v.Listeners[0].Protocol != proto ||
				len(v.Origins) != 1 || v.Origins[0].URL != s.Stream.Target || v.Origins[0].Healthy != nil {
				t.Fatal(v)
			}
			s.ID = "unrelated"
			if m.RuntimeStatus(s).Listeners[0].Listening {
				t.Fatal("shared another stream's listener")
			}
		})
	}
}

func TestRuntimeStatusBounds(t *testing.T) {
	p := &upstreamPool{check: model.HealthCheckConfig{Enabled: true}}
	for range runtimeLimit + 1 {
		p.stats = append(p.stats, model.Upstream{URL: "https://user:private@foo.test/path?private", LastError: "GET https://user:private@foo.test/path?private"})
	}
	var v RuntimeStatus
	v.addPool(strings.Repeat("a", 1000), p)
	data, err := json.Marshal(v)
	if err != nil || !v.Limited || len(v.Origins) != runtimeLimit || strings.Contains(string(data), "private") ||
		v.Origins[0].URL != "https://foo.test/path" || len(v.Origins[0].Path) > 256 {
		t.Fatal("unexpected limits or URL exposure")
	}
}
