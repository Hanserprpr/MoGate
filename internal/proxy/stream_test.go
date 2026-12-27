package proxy

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mogate/internal/model"
)

func tcpEcho(t *testing.T, tag string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				fmt.Fprint(conn, tag)
				io.Copy(conn, conn)
			}()
		}
	}()
	return ln.Addr().String()
}

func TestStreamAtomicTCP(t *testing.T) {
	m, _ := setup(t)
	m.bindHost = "127.0.0.1"
	s := siteFor(t, "")
	s.Stream = &model.StreamConfig{Protocol: "tcp", Target: tcpEcho(t, "a"), AllowedCIDRs: []string{"127.0.0.0/8"}}
	addr := fmt.Sprintf("127.0.0.1:%d", s.ListenPort)
	dial := func(want string) net.Conn {
		t.Helper()
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(2 * time.Second))
		fmt.Fprint(c, "test")
		out := make([]byte, 5)
		if _, err := io.ReadFull(c, out); err != nil || string(out) != want+"test" {
			t.Fatal(err, string(out))
		}
		return c
	}
	load(t, m, s)
	conn := dial("a")
	defer conn.Close()
	load(t, m, s)
	if _, err := conn.Write([]byte("1")); err != nil {
		t.Fatal(err)
	}
	if got, err := bufio.NewReader(conn).ReadByte(); err != nil || got != '1' {
		t.Fatal(err, got)
	}
	if stats := m.StreamStatus(s.ID); stats.Active != 1 || stats.Accepted != 1 {
		t.Fatal(stats)
	}
	s.Stream.Target = tcpEcho(t, "b")
	fail := errors.New("db rollback")
	if err := m.ReloadConfig([]model.Site{s}, model.Settings{}, "data", func() error { return fail }); !errors.Is(err, fail) {
		t.Fatal(err)
	}
	dial("a").Close()
	load(t, m, s)
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("old session retained after rule changed")
	}
	dial("b").Close()
	web := siteFor(t, "http://app.example")
	web.ListenPort = s.ListenPort
	if err := m.Reload([]model.Site{s, web}); err == nil {
		t.Fatal("HTTP and stream on same port accepted")
	}
	dial("b").Close()
	load(t, m)
	if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		c.Close()
		t.Fatal("socket still active")
	}
}

func TestStreamUDP(t *testing.T) {
	m, _ := setup(t)
	m.bindHost = "127.0.0.1"
	up, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, peer, err := up.ReadFrom(buf)
			if err != nil {
				return
			}
			up.WriteTo(buf[:n], peer)
		}
	}()
	s := siteFor(t, "")
	s.Stream = &model.StreamConfig{Protocol: "udp", Target: up.LocalAddr().String(), AllowedCIDRs: []string{"127.0.0.1"}, IdleTimeoutSec: 1}
	load(t, m, s)
	client, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", s.ListenPort))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(3 * time.Second))
	for _, part := range []string{"one", "another\x00packet"} {
		if _, err := client.Write([]byte(part)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 128)
		if n, err := client.Read(buf); err != nil || string(buf[:n]) != part {
			t.Fatal(n, err)
		}
	}
	if stats := m.StreamStatus(s.ID); stats.Active != 1 || stats.Accepted != 1 {
		t.Fatal(stats)
	}
	s.Stream.AllowedCIDRs = []string{"192.0.2.0/24"}
	load(t, m, s)
	if _, err := client.Write([]byte("restricted")); err != nil {
		t.Fatal(err)
	}
	client.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := client.Read(make([]byte, 10)); err == nil || m.StreamStatus(s.ID).Denied != 1 {
		t.Fatal("UDP allowlist not applied")
	}
}

func TestStreamTLSBySNI(t *testing.T) {
	m, _ := setup(t)
	m.bindHost = "127.0.0.1"
	upstream := func(id string) *httptest.Server {
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, id+" "+r.TLS.ServerName) }))
		t.Cleanup(s.Close)
		return s
	}
	a, b := upstream("A"), upstream("B")
	s := siteFor(t, "")
	s.Stream = &model.StreamConfig{Protocol: "tcp", SNI: []model.SNIRoute{{Name: "exact.example.com", Target: a.Listener.Addr().String()}, {Name: "*.example.com", Target: b.Listener.Addr().String()}}}
	load(t, m, s)
	for host, want := range map[string]string{"exact.example.com": "A", "other.example.com": "B"} {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", fmt.Sprintf("127.0.0.1:%d", s.ListenPort), &tls.Config{ServerName: host, InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
		body, err := io.ReadAll(conn)
		conn.Close()
		if err != nil || !strings.HasSuffix(string(body), want+" "+host) {
			t.Fatal(string(body), err)
		}
	}
}

func TestStreamHalfCloseAndPacing(t *testing.T) {
	m, _ := setup(t)
	m.bindHost = "127.0.0.1"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(6 * time.Second))
		body, err := io.ReadAll(c)
		if err == nil {
			fmt.Fprintf(c, "received %d", len(body))
		}
	}()
	site := siteFor(t, "")
	site.Stream = &model.StreamConfig{Protocol: "tcp", Target: ln.Addr().String(), IdleTimeoutSec: 1, LimitRateKB: 2, MaxSessions: 1}
	load(t, m, site)
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", site.ListenPort), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(6 * time.Second))
	start := time.Now()
	if _, err := io.WriteString(conn, strings.Repeat("s", 3072)); err != nil {
		t.Fatal(err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(conn)
	if err != nil || string(body) != "received 3072" || time.Since(start) < 1400*time.Millisecond {
		t.Fatal(err, string(body), time.Since(start))
	}
	site.HealthCheck.Enabled = true
	if err := ValidateSite(site); err == nil {
		t.Fatal("HTTP health check accepted for opaque stream")
	}
}
