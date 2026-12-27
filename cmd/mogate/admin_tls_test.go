package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"mogate/internal/config"
	"mogate/internal/storage"
)

func freeAddr(t *testing.T) *net.TCPAddr {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr)
}

func TestDirectStartupInitialPassword(t *testing.T) {
	t.Setenv("MOGATE_ADMIN_PASSWORD", "")
	dir := t.TempDir()
	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(previous)

	// Exercise normal startup and shut down as soon as the listeners are ready.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := run(ctx, config.Config{DataDir: dir, AdminAddr: "127.0.0.1:0", ProxyLoopback: true}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "initial-admin-password")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatal("expected a regular 0600 credential file", info, err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	password, ok := bytes.CutSuffix(raw, []byte("\n"))
	if !ok || len(password) == 0 || bytes.ContainsAny(password, "\r\n") {
		t.Fatal("expected exactly one newline-terminated password")
	}
	if bytes.Contains(logs.Bytes(), password) || !strings.Contains(logs.String(), path) {
		t.Fatal("startup must log the credential path without the password")
	}
	db, err := storage.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	admin, err := db.User("admin")
	if err != nil || !admin.MustChangePassword || bcrypt.CompareHashAndPassword([]byte(admin.PasswordHash), password) != nil {
		t.Fatal("credential file does not match the first-login admin account", err)
	}
}

func TestInitialPasswordFileReplacesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "initial-admin-password")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	got, err := writeInitialPasswordFile(dir, "generated")
	if err != nil || got != path {
		t.Fatal(got, err)
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "untouched" {
		t.Fatal("credential write modified a symlink target", err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "generated\n" {
		t.Fatal("credential file was not written", err)
	}
}

func TestAdminHTTPS(t *testing.T) {
	for _, name := range []string{"MOGATE_ADMIN_TLS_SELF_SIGNED", "MOGATE_ADMIN_TLS_CERT", "MOGATE_ADMIN_TLS_KEY", "MOGATE_ADMIN_INSECURE_HTTP"} {
		t.Setenv(name, "")
	}
	t.Setenv("MOGATE_ADMIN_PASSWORD", "test-password")
	dir := t.TempDir()
	self := []string{"-data-dir", dir, "-admin-tls-self-signed"}
	var original []byte
	for _, mode := range []string{"first", "restart", "custom"} {
		t.Run(mode, func(t *testing.T) {
			addr, demo := freeAddr(t).String(), freeAddr(t)
			args := self
			certFile := filepath.Join(dir, "admin-tls", "cert.pem")
			keyFile := filepath.Join(dir, "admin-tls", "key.pem")
			want := original
			if mode == "custom" {
				customDir := t.TempDir()
				custom, err := adminCertificate(config.Config{DataDir: customDir, AdminTLSSelfSigned: true, AdminAddr: "admin.example.org:443"})
				if err != nil {
					t.Fatal(err)
				}
				want = custom.Certificate[0]
				certFile = filepath.Join(customDir, "admin-tls", "cert.pem")
				keyFile = filepath.Join(customDir, "admin-tls", "key.pem")
				args = []string{"-data-dir", t.TempDir(), "-admin-tls-cert", certFile, "-admin-tls-key", keyFile}
			}
			cfg, err := config.Parse(append(args, "-admin-addr", addr, "-proxy-loopback"))
			if err != nil {
				t.Fatal(err)
			}
			// Use ephemeral ports even when the developer is running a local instance.
			initCfg := cfg
			initCfg.Command.Name = "init-only"
			if err := runAdmin(initCfg, nil, io.Discard); err != nil {
				t.Fatal(err)
			}
			db, err := storage.Open(cfg.DataDir)
			if err != nil {
				t.Fatal(err)
			}
			site, err := db.Site("site-1")
			if err != nil {
				t.Fatal(err)
			}
			if mode == "restart" {
				// Simulate a pre-HTTPS database.
				site.Upstream = "http://" + addr + "/internal/echo"
				site.Upstreams[0].URL = site.Upstream
			} else if site.Upstream != "https://"+addr+"/internal/echo" {
				t.Fatal(site.Upstream)
			}
			site.ListenPort = demo.Port
			if err := db.SaveSite(site); err != nil {
				t.Fatal(err)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- run(ctx, cfg); close(done) }()
			defer func() {
				cancel()
				select {
				case err := <-done:
					if err != nil {
						t.Error(err)
					}
				case <-time.After(12 * time.Second):
					t.Error("shutdown timed out")
				}
			}()
			client := &http.Client{Timeout: 5 * time.Second}
			defer client.CloseIdleConnections()
			base := "https://" + addr + "/api/v1"
			var response *http.Response
			for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
				select {
				case err := <-done:
					t.Fatalf("early shutdown: %v", err)
				case <-time.After(30 * time.Millisecond):
				}
				pem, err := os.ReadFile(certFile)
				if err != nil {
					continue
				}
				roots := x509.NewCertPool()
				if !roots.AppendCertsFromPEM(pem) {
					t.Fatal("bad PEM")
				}
				client.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MaxVersion: tls.VersionTLS12}}
				response, err = client.Get(base + "/health")
				if err == nil {
					break
				}
			}
			if response == nil {
				t.Fatal("HTTPS never became ready")
			}
			checkBody(t, response, `"status":"ok"`)
			leaf := response.TLS.PeerCertificates[0]
			if mode == "first" {
				original = leaf.Raw
			}
			if want != nil && !bytes.Equal(leaf.Raw, want) {
				t.Fatal("certificate changed")
			}
			if mode == "custom" {
				if err := leaf.VerifyHostname("admin.example.org"); err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(filepath.Join(cfg.DataDir, "admin-tls")); !os.IsNotExist(err) {
					t.Fatal("generated an unexpected pair")
				}
			}
			key, ok := leaf.PublicKey.(*ecdsa.PublicKey)
			if !ok || key.Curve != elliptic.P256() || leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) != nil {
				t.Fatal("wrong certificate")
			}
			if lifetime := leaf.NotAfter.Sub(leaf.NotBefore); lifetime < 365*24*time.Hour || lifetime > 367*24*time.Hour {
				t.Fatal(lifetime)
			}
			for _, host := range []string{"localhost", "127.0.0.1", "::1"} {
				if err := leaf.VerifyHostname(host); err != nil {
					t.Fatal(err)
				}
			}
			if info, err := os.Stat(keyFile); err != nil || info.Mode().Perm() != 0600 {
				t.Fatal(info, err)
			}
			resp, err := client.Get("http://" + demo.String() + "/demo")
			if err != nil {
				t.Fatal(err)
			}
			checkBody(t, resp, `"path":"/demo"`)
			resp, err = client.Post(base+"/auth/login", "application/json", strings.NewReader(`{"username":"admin","password":"test-password"}`))
			if err != nil {
				t.Fatal(err)
			}
			var login struct{ Data struct{ Token string } }
			err = json.NewDecoder(resp.Body).Decode(&login)
			resp.Body.Close()
			if err != nil || login.Data.Token == "" {
				t.Fatal("login failed", err)
			}
			req, err := http.NewRequest("POST", base+"/engines/test", strings.NewReader(`{"site_id":"site-1","vectors":["sqli"]}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+login.Data.Token)
			resp, err = client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			checkBody(t, resp, `"blocked":true`)
		})
	}
}

func checkBody(t *testing.T, resp *http.Response, want string) {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 || !bytes.Contains(b, []byte(want)) {
		t.Fatalf("HTTP %d: %s, %v", resp.StatusCode, b, err)
	}
}

func TestAdminTLSRenewal(t *testing.T) {
	cfg := config.Config{DataDir: t.TempDir(), AdminTLSSelfSigned: true, AdminAddr: "localhost:9443"}
	first, err := adminCertificate(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.AdminAddr = "192.0.2.42:9443"
	renewed, err := adminCertificate(cfg)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(renewed.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := leaf.VerifyHostname("192.0.2.42"); err != nil {
		t.Fatal(err)
	}
	if !first.PrivateKey.(*ecdsa.PrivateKey).Equal(renewed.PrivateKey) {
		t.Fatal("changed the key during renewal")
	}
}
