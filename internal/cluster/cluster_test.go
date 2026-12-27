package cluster

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mogate/internal/model"
)

func waitFor(t *testing.T, fn func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if fn() {
			return
		}
	}
	t.Fatal("timed out waiting for cluster state")
}

func TestLoopbackRedis(t *testing.T) {
	for addr, want := range map[string]bool{
		"redis://LOCALHOST:6379": true,
		"127.24.5.6:6379":        true,
		"redis://[::1]:6379":     true,
		"/tmp/redis.sock":        true,
		"redis://10.0.0.1:6379":  false,
		"localhost.example:6379": false,
		"[2001:db8::1]:6379":     false,
	} {
		if got := isLoopbackRedis(addr); got != want {
			t.Errorf("isLoopbackRedis(%q) = %v, want %v", addr, got, want)
		}
	}
}

func TestRedisPlaintextRemoteStatus(t *testing.T) {
	// Use the non-loopback wildcard on a private test port so no external
	// Redis service is contacted.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	remote := fmt.Sprintf("0.0.0.0:%d", ln.Addr().(*net.TCPAddr).Port)
	for _, tc := range []struct {
		addr      string
		tls, warn bool
	}{
		{"redis://" + remote, false, true},
		{ln.Addr().String(), false, false},
		{remote, true, false},
		{"rediss://" + remote, false, false},
	} {
		var logs strings.Builder
		old := log.Writer()
		log.SetOutput(&logs)
		a := Start(model.ClusterConfig{Enabled: true, RedisAddr: tc.addr, TLSEnabled: tc.tls}, nil, nil, nil)
		a.Close()
		<-a.done
		log.SetOutput(old)
		if got := a.Status().PlaintextRemote; got != tc.warn {
			t.Fatalf("%+v: plaintext_remote = %v", tc, got)
		}
		a.setStatus(1, "")
		status, err := json.Marshal(a.Status())
		if err != nil || strings.Contains(string(status), `"plaintext_remote":true`) != tc.warn {
			t.Fatal(tc, string(status), err)
		}
		warning := "cluster: warning: connecting to remote Redis " + remote + " without TLS; enable cluster.tls_enabled for production"
		if n := strings.Count(logs.String(), "cluster: warning:"); (tc.warn && (n != 1 || !strings.Contains(logs.String(), warning))) || (!tc.warn && n != 0) {
			t.Fatalf("%+v: unexpected warning log %q", tc, logs.String())
		}
	}
}

func TestDisabledAndUnavailable(t *testing.T) {
	if a := Start(model.ClusterConfig{}, nil, nil, nil); a != nil {
		t.Fatal("created adapter when disabled")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	a := Start(model.ClusterConfig{Enabled: true, RedisAddr: addr, NodeID: "bad", SyncIntervalSec: 1}, nil, func() ([]model.IPRule, error) { return nil, nil }, func() error { return nil })
	defer a.Close()
	waitFor(t, func() bool { return a.Status().LastError != "connecting" })
	if st := a.Status(); st.Connected || st.LastError == "" {
		t.Fatal(st)
	}
	for _, local := range []bool{false, true} {
		if a.Allow(t.Context(), model.CCRule{}, "s", "/", "ip", true, local) != local {
			t.Fatal("did not fall back")
		}
	}
	a.Close()
	select {
	case <-a.done:
	case <-time.After(2 * time.Second):
		t.Fatal("worker still running")
	}
}

// Exercise real Redis semantics with a private Unix socket, no network port,
// no persistence and no dependency on the user's Redis instance.
func TestTwoRedisNodes(t *testing.T) {
	bin, err := exec.LookPath("redis-server")
	if err != nil {
		t.Skip("redis-server not installed")
	}
	dir := t.TempDir()
	socket := filepath.Join(dir, "r.sock")
	ctx, cancel := context.WithCancel(t.Context())
	cmd := exec.CommandContext(ctx, bin, "--port", "0", "--unixsocket", socket, "--save", "", "--appendonly", "no", "--dir", dir)
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	defer func() { cancel(); cmd.Wait() }()
	waitFor(t, func() bool {
		conn, err := net.DialTimeout("unix", socket, time.Second)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	})
	var banned atomic.Bool
	var reloads atomic.Int32
	const ip = "192.0.2.45"
	cfg := model.ClusterConfig{Enabled: true, RedisAddr: socket, NodeID: "a", SyncIntervalSec: 1, DistributedCC: true}
	a := Start(cfg, nil, func() ([]model.IPRule, error) {
		if !banned.Load() {
			return nil, nil
		}
		return []model.IPRule{{ID: "ban", Source: "event", ListType: "blacklist", IPCIDR: ip}}, nil
	}, func() error { return nil })
	cfg.NodeID = "b"
	b := Start(cfg, nil, func() ([]model.IPRule, error) { return nil, nil }, func() error { reloads.Add(1); return nil })
	defer func() { a.Close(); b.Close(); <-a.done; <-b.done }()
	waitFor(t, func() bool { return a.Status().ActiveNodes == 2 && b.Status().ActiveNodes == 2 })
	if ttl := b.client.TTL(ctx, "mogate:nodes:a").Val(); ttl <= 0 || ttl > 30*time.Second {
		t.Fatal(ttl)
	}
	banned.Store(true)
	a.Notify()
	waitFor(t, func() bool { _, ok := b.Match(ip); return ok && reloads.Load() > 0 })
	banned.Store(false)
	a.Notify()
	waitFor(t, func() bool { _, ok := b.Match(ip); return !ok && reloads.Load() > 1 })
	r := model.CCRule{ID: "cc", MaxRequests: 1, WindowSeconds: 60, BanSeconds: 5}
	if !a.Allow(ctx, r, "s", "/", ip, true, true) || b.Allow(ctx, r, "s", "/", ip, true, true) || a.Allow(ctx, r, "s", "/", ip, true, true) {
		t.Fatal("distributed limit or penalty failed")
	}
	cancel()
	waitFor(t, func() bool { return !a.Status().Connected })
	if !a.Allow(t.Context(), r, "s", "/", ip, true, true) {
		t.Fatal("lost local fallback after disconnect")
	}
}

type redisTestPKI struct {
	ca, clientCert, clientKey, serverKey string
	server                               tls.Certificate
}

func newRedisTestPKI(t *testing.T) redisTestPKI {
	t.Helper()
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	now := time.Now()
	caKey := key()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "MoGate Redis test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	sign := func(template *x509.Certificate, k *ecdsa.PrivateKey) string {
		der, err := x509.CreateCertificate(rand.Reader, template, ca, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	leaf := func(serial int64, usage x509.ExtKeyUsage) (string, string) {
		k := key()
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		cert := &x509.Certificate{
			SerialNumber: big.NewInt(serial), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
			DNSNames: []string{"redis.test"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		}
		return sign(cert, k), string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	}
	pki := redisTestPKI{ca: sign(ca, caKey)}
	serverCert, serverKey := leaf(2, x509.ExtKeyUsageServerAuth)
	server, err := tls.X509KeyPair([]byte(serverCert), []byte(serverKey))
	if err != nil {
		t.Fatal(err)
	}
	pki.server, pki.serverKey = server, serverKey
	pki.clientCert, pki.clientKey = leaf(3, x509.ExtKeyUsageClientAuth)
	return pki
}

// Serve just enough RESP for the adapter's heartbeat, ban sync and Pub/Sub
// subscription. Every connection, including the subscriber, must use TLS.
func serveRedisRESP(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(conn)
	for {
		var count int
		if _, err := fmt.Fscanf(r, "*%d\r\n", &count); err != nil || count < 1 || count > 32 {
			return
		}
		var cmd string
		for i := 0; i < count; i++ {
			var size int
			if _, err := fmt.Fscanf(r, "$%d\r\n", &size); err != nil || size < 0 || size > 4096 {
				return
			}
			arg := make([]byte, size+2)
			if _, err := io.ReadFull(r, arg); err != nil {
				return
			}
			if i == 0 {
				cmd = strings.ToLower(string(arg[:size]))
			}
		}
		var reply string
		switch cmd {
		case "hello":
			reply = "-ERR unknown command 'hello'\r\n" // RESP2
		case "client", "set":
			reply = "+OK\r\n"
		case "hset":
			reply = ":1\r\n"
		case "scan":
			reply = "*2\r\n$1\r\n0\r\n*1\r\n+mogate:nodes:test\r\n"
		case "subscribe":
			reply = "*3\r\n+subscribe\r\n+" + channel + "\r\n:1\r\n"
		default:
			reply = "-ERR unsupported command\r\n"
		}
		if _, err := io.WriteString(conn, reply); err != nil {
			return
		}
	}
}

func (pki redisTestPKI) listen(t *testing.T, mutual bool) string {
	t.Helper()
	cfg := &tls.Config{Certificates: []tls.Certificate{pki.server}, MinVersion: tls.VersionTLS12}
	if mutual {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = x509.NewCertPool()
		if !cfg.ClientCAs.AppendCertsFromPEM([]byte(pki.ca)) {
			t.Fatal("invalid test CA")
		}
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() { serveRedisRESP(conn) })
		}
	})
	t.Cleanup(func() { ln.Close(); wg.Wait() })
	return ln.Addr().String()
}

func TestRedisTLS(t *testing.T) {
	pki := newRedisTestPKI(t)
	addr, mutualAddr := pki.listen(t, false), pki.listen(t, true)
	for _, tc := range []struct {
		name      string
		cfg       model.ClusterConfig
		connected bool
	}{
		{"trusted", model.ClusterConfig{RedisAddr: addr, TLSEnabled: true, TLSCACert: pki.ca}, true},
		{"untrusted", model.ClusterConfig{RedisAddr: addr, TLSEnabled: true}, false},
		{"server-name-mismatch", model.ClusterConfig{RedisAddr: "rediss://" + addr, TLSCACert: pki.ca, TLSServerName: "other.test"}, false},
		{"rediss", model.ClusterConfig{RedisAddr: "ReDiSs://" + addr, TLSCACert: pki.ca, TLSServerName: "redis.test"}, true},
		{"explicit-insecure", model.ClusterConfig{RedisAddr: "redis://" + addr, TLSEnabled: true, TLSInsecureSkipVerify: true}, true},
		{"missing-client", model.ClusterConfig{RedisAddr: mutualAddr, TLSEnabled: true, TLSCACert: pki.ca}, false},
		{"mtls", model.ClusterConfig{RedisAddr: mutualAddr, TLSEnabled: true, TLSCACert: pki.ca, TLSClientCert: pki.clientCert, TLSClientKey: pki.clientKey}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			cfg.Enabled, cfg.NodeID, cfg.SyncIntervalSec = true, "test", 60
			if err := ValidateTLS(cfg); err != nil {
				t.Fatal(err)
			}
			a := Start(cfg, nil, func() ([]model.IPRule, error) { return nil, nil }, func() error { return nil })
			defer func() { a.Close(); <-a.done }()
			waitFor(t, func() bool { return a.Status().LastError != "connecting" })
			st := a.Status()
			if st.Connected != tc.connected || (tc.connected && st.ActiveNodes != 1) || (!tc.connected && st.LastError != "Redis synchronization failed") {
				t.Fatalf("unexpected TLS status: %+v", st)
			}
			if !a.Matches(cfg) {
				t.Fatal("original cluster configuration was modified")
			}
			cfg.TLSClientKey += "changed"
			if a.Matches(cfg) {
				t.Fatal("client key rotation ignored")
			}
		})
	}
}

func TestValidateTLS(t *testing.T) {
	pki := newRedisTestPKI(t)
	for _, cfg := range []model.ClusterConfig{
		{TLSCACert: "bad CA"},
		{TLSClientKey: pki.clientKey},
		{TLSClientCert: pki.clientCert},
		{TLSClientCert: pki.clientCert, TLSClientKey: pki.serverKey},
		{TLSClientCert: "invalid", TLSClientKey: "private material"},
	} {
		cfg.Enabled, cfg.TLSEnabled, cfg.RedisAddr = true, true, "redis.test:6379"
		if err := ValidateTLS(cfg); err == nil || (cfg.TLSClientKey != "" && strings.Contains(err.Error(), cfg.TLSClientKey)) {
			t.Fatal("expected a sanitized validation error")
		}
		a := Start(cfg, nil, nil, nil)
		a.Notify()
		a.Close()
		if st := a.Status(); st.Connected || st.LastError != "invalid Redis TLS configuration" || a.client != nil {
			t.Fatal(st)
		}
		select {
		case <-a.done:
		default:
			t.Fatal("invalid configuration started a worker")
		}
	}
	if err := ValidateTLS(model.ClusterConfig{RedisAddr: "rediss://missing-port"}); err == nil {
		t.Fatal("accepted invalid TLS address")
	}
	tc, err := buildTLSConfig(model.ClusterConfig{RedisAddr: "rediss://[::1]:6379"})
	if err != nil || tc.ServerName != "::1" || tc.MinVersion != tls.VersionTLS12 || tc.InsecureSkipVerify {
		t.Fatal("wrong Redis TLS defaults", err)
	}
	if tc, err := buildTLSConfig(model.ClusterConfig{RedisAddr: "redis://host:6379"}); err != nil || tc != nil {
		t.Fatal("plaintext Redis unexpectedly enabled TLS", err)
	}
}
