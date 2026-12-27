package proxy

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"mogate/internal/model"
)

func TestProxyProtocolUpgrades(t *testing.T) {
	m, _ := setup(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("HTTP2-Settings") != "" {
			t.Error("origin received HTTP2-Settings")
		}
		if upgrade := r.Header.Get("Upgrade"); upgrade != "" {
			w.Header().Set("Connection", "Upgrade")
			w.Header().Set("Upgrade", upgrade)
			w.WriteHeader(http.StatusSwitchingProtocols)
			return
		}
		if strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") {
			t.Error("origin received dangling upgrade token")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer up.Close()
	site := siteFor(t, up.URL)
	client := up.Client()
	client.Timeout = 5 * time.Second
	for _, tc := range []struct {
		mode, upgrade string
		wantSwitch    bool
	}{
		{"protect", "h2c", false},
		{"observe", "TLS/1.0", false},
		{"protect", "websocket, h2c", false},
		{"protect", "WebSocket", true},
		{"bypass", "h2c", true},
	} {
		site.Mode = tc.mode
		load(t, m, site)
		req, err := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d/", site.ListenPort), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "app.local"
		req.Header.Set("Connection", "Upgrade, HTTP2-Settings")
		req.Header.Set("Upgrade", tc.upgrade)
		if tc.upgrade == "h2c" {
			req.Header.Set("HTTP2-Settings", "AAQAAP__")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(tc, err)
		}
		resp.Body.Close()
		if tc.wantSwitch {
			if resp.StatusCode != http.StatusSwitchingProtocols || !strings.EqualFold(resp.Header.Get("Upgrade"), tc.upgrade) {
				t.Fatal(tc, resp.StatusCode, resp.Header)
			}
		} else if resp.StatusCode != http.StatusNoContent {
			t.Fatal(tc, resp.StatusCode, resp.Header)
		}
	}
}

func TestStripDisallowedUpgrade(t *testing.T) {
	h := make(http.Header)
	h.Add("Connection", "keep-alive, UpGRade")
	h.Add("Connection", "upgrade, Other")
	h.Set("Upgrade", "h2c")
	h.Set("HTTP2-Settings", "AAQAAP__")
	stripDisallowedUpgrade(h)
	if got := strings.Join(h.Values("Connection"), ","); got != "keep-alive,Other" || h.Get("Upgrade") != "" || h.Get("HTTP2-Settings") != "" {
		t.Fatal(h)
	}
	h.Set("Connection", "Upgrade")
	h.Add("Upgrade", "websocket")
	h.Add("Upgrade", "h2c")
	stripDisallowedUpgrade(h)
	if len(h) != 0 {
		t.Fatal(h)
	}
}

func TestPerIPConcurrentConnections(t *testing.T) {
	m, _ := setup(t)
	up := httptest.NewServer(http.NotFoundHandler())
	defer up.Close()
	site := siteFor(t, up.URL)
	load(t, m, site)
	s := *m.settings.Load()
	if s.MaxConnsPerIP != 128 || s.SlowHeaderTimeoutSec != 10 {
		t.Fatal(s)
	}
	s.MaxConnsPerIP, s.SlowHeaderTimeoutSec = 1, 4
	if err := m.SetSettings(s); err != nil {
		t.Fatal(err)
	}
	server := m.listeners[endpoint{port: site.ListenPort}].server
	if server.ReadHeaderTimeout != 4*time.Second || server.IdleTimeout != 60*time.Second || server.MaxHeaderBytes != 64<<10 {
		t.Fatal("unexpected proxy header guards")
	}
	dial := func() net.Conn {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", site.ListenPort), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(2 * time.Second))
		return c
	}
	first := dial()
	io.WriteString(first, "GET / HTTP/1.1\r\n")
	second := dial()
	var buf [1]byte
	if _, err := second.Read(buf[:]); err == nil || isTimeout(err) {
		t.Fatalf("excess connection not closed: %v", err)
	}
	first.Close()
	deadline := time.Now().Add(time.Second)
	for {
		m.connections.mu.Lock()
		left := len(m.connections.active)
		m.connections.mu.Unlock()
		if left == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("slot not released")
		}
		time.Sleep(time.Millisecond)
	}
	third := dial()
	io.WriteString(third, "GET / HTTP/1.1\r\n")
	s.MaxConnsPerIP = 0
	if err := m.SetSettings(s); err != nil {
		t.Fatal(err)
	}
	fourth := dial()
	for _, c := range []net.Conn{third, fourth} {
		if c == fourth {
			io.WriteString(c, "GET / HTTP/1.1\r\n")
		}
		io.WriteString(c, "Host: app.local\r\nConnection: close\r\n\r\n")
		if _, err := c.Read(buf[:]); err != nil || buf[0] != 'H' {
			t.Fatalf("disabled limiter rejected connection: %v", err)
		}
	}
}

func TestSlowHeaderTimeout(t *testing.T) {
	m, _ := setup(t)
	up := httptest.NewServer(http.NotFoundHandler())
	defer up.Close()
	site := siteFor(t, up.URL)
	s := *m.settings.Load()
	s.SlowHeaderTimeoutSec = 1
	if err := m.SetSettings(s); err != nil {
		t.Fatal(err)
	}
	load(t, m, site)
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", site.ListenPort), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	start := time.Now()
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: app.local\r\nX-Incomplete: "); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, conn); isTimeout(err) || time.Since(start) < 700*time.Millisecond {
		t.Fatalf("did not enforce the 1-second header deadline: %v (%v)", time.Since(start), err)
	}
}

func isTimeout(err error) bool {
	e, ok := err.(net.Error)
	return ok && e.Timeout()
}

// Based on the JA4 specification's published cipher and extension vector,
// adding GREASE in every applicable vector and fragmenting the handshake.
func TestFragmentedClientHello(t *testing.T) {
	decode := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	vec := func(b []byte) []byte { return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...) }
	body := append([]byte{3, 3}, make([]byte, 33)...)
	body = append(body, vec(decode("0a0a130113021303c02bc02fc02cc030cca9cca8c013c014009c009d002f0035"))...)
	body = append(body, 1, 0)
	legacyLen := len(body)
	var exts []byte
	for _, ext := range []string{"001b", "0000", "0033", "00100003026832", "4469", "0017", "002d", "000d00121a1a04030804040105030805050108060601", "0005", "0023", "0012", "002b062a2a03040303", "ff01", "000b0100", "000a00063a3a001d0017", "0015", "4a4a"} {
		b := decode(ext)
		exts = append(exts, b[:2]...)
		exts = append(exts, vec(b[2:])...)
	}
	body = append(body, vec(exts)...)
	msg := append([]byte{1, 0}, vec(body)...)
	record := func(chunk []byte) []byte { return append([]byte{22, 3, 1}, vec(chunk)...) }
	wire := append(record(msg[:3]), record(msg[3:])...)
	for _, step := range []int{1, 5, 16, len(wire)} {
		c := new(helloConn)
		for i := 0; i < len(wire); i += step {
			end := min(i+step, len(wire))
			if c.capture(wire[i:end]) != (end == len(wire)) {
				t.Fatal("unexpected completion", i)
			}
		}
		if c.fp.JA3 != "c7240d90981bb4a546a859dd3bd5457c" || c.fp.JA4 != "t13d1516h2_8daaf6152771_e5627efa2ab1" {
			t.Fatalf("step %d: %+v", step, c.fp)
		}
	}
	for _, malformed := range [][]byte{{22, 3, 1, 255, 255}, {22, 3, 1, 0, 4, 1, 255, 255, 255}, {23, 3, 1, 0, 2, 1, 1}} {
		c := new(helloConn)
		if !c.capture(malformed) || c.fp.JA3 != "" {
			t.Fatal("malformed handshake accepted")
		}
	}
	for i := 0; i < len(body); i++ {
		if i == legacyLen { // A legacy ClientHello without extensions is valid.
			continue
		}
		if fp := parseClientHello(body[:i]); fp.JA3 != "" {
			t.Fatal("truncation accepted", i)
		}
	}
}

func TestTLSFingerprintCustomRules(t *testing.T) {
	m, sink := setup(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "13812345678")
	}))
	defer up.Close()
	https := httptest.NewTLSServer(http.NotFoundHandler())
	defer https.Close()
	site := siteFor(t, up.URL)
	cert := https.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	site.TLSEnabled = true
	site.CertPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
	site.KeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	site.DLP = model.DefaultDLP()
	site.DLP.Enabled = true
	load(t, m, site)
	client := https.Client()
	_, _ = request(t, client, site, "app.local", "/", "")
	e := <-sink.events
	if e.Engine != "dlp" || len(e.JA3Hash) != 32 || len(e.JA4) != 36 || e.BotFingerprint != "go-http-client" {
		t.Fatalf("missing TLS metadata: %+v", e)
	}
	rule := model.CustomRule{ID: "tls", Enabled: true, Action: "block", Logic: "AND", Conditions: []model.Condition{
		{Field: "ja3", Operator: "eq", Value: e.JA3Hash}, {Field: "ja4", Operator: "eq", Value: e.JA4},
	}}
	if err := m.pipeline.Reload(model.Policy{CustomRules: []model.CustomRule{rule}}); err != nil {
		t.Fatal(err)
	}
	resp, _ := request(t, client, site, "app.local", "/", "")
	if resp.StatusCode != 403 {
		t.Fatal(resp.StatusCode)
	}
	hit := <-sink.events
	if hit.Engine != "custom" || hit.JA3Hash != e.JA3Hash || hit.JA4 != e.JA4 || hit.BotFingerprint != e.BotFingerprint {
		t.Fatalf("wrong hit: %+v", hit)
	}
}

func TestBotMarkers(t *testing.T) {
	for ua, want := range map[string]string{
		"sqlmap/1.0": "sqlmap", "Mozilla/5.0 (Nikto/2.5)": "nikto",
		"curl/8.0": "curl", "python-urllib3/2.0": "python-urllib3",
		"python-requests/2.1": "python-requests", "Mozilla/5.0": "",
	} {
		r := httptest.NewRequest("GET", "http://app.local", nil)
		r.Header.Set("User-Agent", ua)
		r.Header.Set("JA3", "spoof")
		r.Header.Set("JA4", "spoof")
		var event model.AttackEvent
		attachFingerprint(r, &event)
		if event.BotFingerprint != want || event.JA3Hash != "" || event.JA4 != "" {
			t.Errorf("unexpected fingerprint for %q: %+v", ua, event)
		}
	}
}

func TestModernCompression(t *testing.T) {
	for _, enc := range []string{"br", "zstd"} {
		t.Run(enc, func(t *testing.T) {
			encode := func(data string) []byte {
				var b bytes.Buffer
				var writer io.WriteCloser
				if enc == "br" {
					writer = brotli.NewWriterLevel(&b, brotli.BestSpeed)
				} else {
					w, err := zstd.NewWriter(&b, zstd.WithEncoderConcurrency(1), zstd.WithEncoderLevel(zstd.SpeedFastest))
					if err != nil {
						t.Fatal(err)
					}
					writer = w
				}
				if _, err := io.WriteString(writer, data); err != nil {
					t.Fatal(err)
				}
				if err := writer.Close(); err != nil {
					t.Fatal(err)
				}
				return b.Bytes()
			}
			response := func(data []byte) *http.Response {
				h := make(http.Header)
				h.Set("Content-Encoding", enc)
				h.Set("Content-Type", "text/html")
				return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(bytes.NewReader(data)), ContentLength: -1}
			}
			site := model.Site{DLP: model.DefaultDLP(), DynamicEncrypt: model.DynamicEncryptConfig{Enabled: true, EncryptHTML: true}}
			site.DLP.Enabled = true
			site.DLP.Action = "mask"
			resp := response(encode("<p>13812345678</p>"))
			if kinds, err := applyDLP(resp, site.DLP); err != nil || len(kinds) != 1 || resp.Header.Get("Content-Encoding") != "" {
				t.Fatal(kinds, err)
			}
			data, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(data) != "<p>138****5678</p>" {
				t.Fatal(string(data))
			}
			resp = response(encode(samplePage))
			if err := protectResponse(resp, site, "/"); err != nil || resp.Header.Get("Content-Encoding") != "" {
				t.Fatal(err)
			}
			data, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
			checkPayload(t, string(data), samplePage)
			for _, raw := range [][]byte{encode(strings.Repeat("a", protectLimit+1)), {0xff, 0xff}} {
				resp = response(raw)
				if p, err := readBoundedPayload(resp); p != nil || err != nil {
					t.Fatal("guard failed", len(p), err)
				}
				data, _ = io.ReadAll(resp.Body)
				resp.Body.Close()
				if !bytes.Equal(raw, data) {
					t.Fatal("skipped payload corrupted")
				}
			}
		})
	}
}

func TestHTTP1Framing(t *testing.T) {
	for _, secure := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls=%t", secure), func(t *testing.T) {
			m, _ := setup(t)
			var hits atomic.Int32
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				data, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
				}
				w.Write(data)
			}))
			defer up.Close()
			site := siteFor(t, up.URL)
			site.WSGRPCInspect = true
			var cfg *tls.Config
			if secure {
				pair, roots := makeCachedPair(t, "app.local", time.Now().Add(time.Hour))
				site.TLSEnabled = true
				site.CertPEM, site.KeyPEM = string(pair), string(pair)
				cfg = &tls.Config{ServerName: "app.local", RootCAs: roots, NextProtos: []string{"http/1.1"}}
			}
			load(t, m, site)
			addr := fmt.Sprintf("127.0.0.1:%d", site.ListenPort)
			dial := func() (net.Conn, *bufio.Reader) {
				t.Helper()
				c, err := net.DialTimeout("tcp", addr, 2*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				c.SetDeadline(time.Now().Add(5 * time.Second))
				if secure {
					c = tls.Client(c, cfg)
				}
				t.Cleanup(func() { c.Close() })
				return c, bufio.NewReader(c)
			}
			check := func(br *bufio.Reader, status int, want string) {
				t.Helper()
				res, err := http.ReadResponse(br, nil)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(res.Body)
				res.Body.Close()
				if err != nil || res.StatusCode != status || status == 200 && string(body) != want {
					t.Fatalf("status=%d body=%q err=%v", res.StatusCode, body, err)
				}
				if status == 400 {
					if !res.Close {
						t.Fatal("missing connection close")
					}
					if _, err := br.ReadByte(); err != io.EOF {
						t.Fatalf("expected EOF, got %v", err)
					}
				}
			}
			const start = "POST / HTTP/1.1\r\nHost: app.local\r\n"
			const bad = start + "Content-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET / HTTP/1.1\r\nHost: app.local\r\n\r\n"
			for _, wire := range []string{
				bad,
				start + "X-Pad: " + strings.Repeat("a", 4096-len(start+"X-Pad: ")-10) + "\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n",
				"POST / HTTP/1.0\r\nHost: app.local\r\ntRaNsFer-EnCoDing: chunked\r\nCONTENT-LENGTH: 0\r\n\r\n",
				start + "Transfer-Encoding: gzip\r\nContent-Length: 3\r\n\r\n",
			} {
				c, br := dial()
				if _, err := io.WriteString(c, wire); err != nil {
					t.Fatal(err)
				}
				check(br, 400, "")
				if hits.Load() != 0 {
					t.Fatal("conflict reached origin")
				}
			}
			c, br := dial()
			for _, body := range []string{"first", "Content-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n"} {
				fmt.Fprintf(c, start+"Content-Length: %d\r\n\r\n%s", len(body), body)
				check(br, 200, body)
			}
			const chunked = start + "Transfer-Encoding: chunked\r\nTrailer: X-Test\r\n\r\n3;foo=bar\r\nabc\r\n2\r\nde\r\n0\r\nX-Test: end\r\n\r\n"
			io.WriteString(c, chunked)
			check(br, 200, "abcde")
			io.WriteString(c, start+"Expect: 100-continue\r\nContent-Length: 4\r\n\r\n")
			check(br, 100, "")
			io.WriteString(c, "next")
			check(br, 200, "next")
			io.WriteString(c, chunked+bad)
			check(br, 200, "abcde")
			check(br, 400, "")
			if hits.Load() != 5 {
				t.Fatalf("origin received %d requests", hits.Load())
			}
			if secure {
				tr := &http.Transport{TLSClientConfig: cfg.Clone(), ForceAttemptHTTP2: true}
				defer tr.CloseIdleConnections()
				req, _ := http.NewRequest("GET", "https://"+addr+"/", nil)
				req.Host = "app.local"
				res, err := tr.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				res.Body.Close()
				if res.ProtoMajor != 2 || res.StatusCode != 200 {
					t.Fatal(res.Status)
				}
			}
		})
	}
}
