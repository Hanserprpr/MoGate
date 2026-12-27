package proxy

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestBoundSitesStayIsolated(t *testing.T) {
	m, _ := setup(t)
	origin := func(value string) string {
		return localOrigin(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, value) })
	}
	prod := siteFor(t, origin("production"))
	prod.ListenAddresses = []string{"127.0.0.1"}
	stage := prod
	stage.ID = "two"
	stage.ListenAddresses = []string{"::1"}
	stage.Upstream = origin("staging")
	probe, err := net.Listen("tcp6", endpoint{"::1", prod.ListenPort}.String())
	if err != nil {
		t.Skip("IPv6 loopback unavailable", err)
	}
	probe.Close()
	load(t, m, prod, stage)
	if m.LoopbackAddress(prod, prod.Domains[0]) != "127.0.0.1" || m.LoopbackAddress(stage, stage.Domains[0]) != "::1" {
		t.Fatal("local test selected a different site")
	}
	if !slices.Equal(m.Ports(), []int{prod.ListenPort}) || len(m.listeners) != 2 {
		t.Fatal(m.Ports())
	}
	client := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{}}
	defer client.CloseIdleConnections()
	check := func(addr, want string) {
		t.Helper()
		req, err := http.NewRequest("GET", "http://"+endpoint{addr, prod.ListenPort}.String()+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = prod.Domains[0]
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || string(body) != want {
			t.Fatal(err, addr, string(body))
		}
	}
	check("127.0.0.1", "production")
	check("::1", "staging")
	dual := prod
	dual.ListenAddresses = []string{"127.0.0.1", "::1"}
	if err := m.Reload([]model.Site{dual, stage}); err == nil {
		t.Fatal("shared address/domain accepted")
	}
	check("::1", "staging")
	load(t, m, dual)
	check("::1", "production")
	check("127.0.0.1", "production")
	load(t, m, stage)
	if _, found := m.listeners[endpoint{"127.0.0.1", prod.ListenPort}]; found {
		t.Fatal("stale listener")
	}
	check("::1", "staging")
	occupied, err := net.Listen("tcp4", endpoint{"127.0.0.1", prod.ListenPort}.String())
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	committed := false
	if err := m.ReloadWithPolicy([]model.Site{dual}, func() { committed = true }); err == nil || committed {
		t.Fatal("partially activated failed bind")
	}
	check("::1", "staging")
}

func TestBoundListenerACMEAndLoopback(t *testing.T) {
	m, _ := setup(t)
	m.bindHost = "127.0.0.1"
	site := siteFor(t, "http://app")
	site.ListenAddresses = []string{"192.0.2.1"}
	if err := m.Reload([]model.Site{site}); err == nil {
		t.Fatal("escaped loopback mode")
	}
	site.ListenAddresses = []string{"127.0.0.1"}
	site.AutoTLS, site.TLSEnabled, site.HTTP3Enabled = true, true, true
	settings := *m.settings.Load()
	settings.AutoTLSOpen = true
	settings.ACMEHTTPPort = siteFor(t, "").ListenPort
	if err := m.ReloadConfig([]model.Site{site}, settings, t.TempDir(), nil); err != nil {
		t.Fatal(err)
	}
	for _, port := range []int{site.ListenPort, settings.ACMEHTTPPort} {
		l := m.listeners[endpoint{"127.0.0.1", port}]
		if l == nil || !l.Addr().(*net.TCPAddr).IP.IsLoopback() {
			t.Fatal("listener widened", port)
		}
	}
	h := m.http3[endpoint{"127.0.0.1", site.ListenPort}]
	if h == nil || !h.conn.LocalAddr().(*net.UDPAddr).IP.IsLoopback() {
		t.Fatal("QUIC listener widened")
	}
}
