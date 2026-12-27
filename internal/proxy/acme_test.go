package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
	"mogate/internal/model"
)

func makeCachedPair(t *testing.T, host string, expiry time.Time) ([]byte, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "MoGate local test CA"}, DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: expiry, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: private})
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("failed to add test root")
	}
	return append(data, cert...), roots
}

func TestACMEPolicyAndChallenge(t *testing.T) {
	m, _ := setup(t)
	dir := t.TempDir()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "origin") }))
	defer up.Close()
	s := siteFor(t, up.URL)
	s.Domains = []string{"www.example.org", "*.wild.example.org"}
	s.AutoTLS, s.TLSEnabled = true, true
	disabled := s
	disabled.ID = "disabled"
	disabled.Domains = []string{"disabled.example.org"}
	disabled.Enabled = false
	plain := siteFor(t, up.URL)
	plain.ID = "manual"
	plain.Domains = []string{"manual.example.org"}
	settings := model.Settings{AutoTLSOpen: true, ACMEStaging: true, ACMEHTTPPort: plain.ListenPort, ACMEEmail: "dev@example.org"}
	sites := []model.Site{s, plain, disabled}
	if err := m.ReloadConfig(sites, settings, dir, nil); err != nil {
		t.Fatal(err)
	}
	a := m.acme.Load()
	if a.manager.Client.DirectoryURL != stagingDirectory || a.manager.Email != settings.ACMEEmail || string(a.cache) != filepath.Join(dir, "certs", "staging") {
		t.Fatal("staging setup")
	}
	for host, allowed := range map[string]bool{"WWW.Example.org.": true, "www.example.org:80": true, "disabled.example.org": false, "manual.example.org": false, "unknown.example.org": false, "x.wild.example.org": false, "": false} {
		if (a.manager.HostPolicy(t.Context(), host) == nil) != allowed {
			t.Errorf("policy for %s", host)
		}
	}
	if err := a.cache.Put(t.Context(), "proof+http-01", []byte("challenge-token")); err != nil {
		t.Fatal(err)
	}
	probe := func(port int, host, path string, want int, body string) {
		t.Helper()
		req, _ := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d%s", port, path), nil)
		req.Host = host
		resp, err := up.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != want || !strings.Contains(string(b), body) {
			t.Fatalf("challenge response %d %s", resp.StatusCode, b)
		}
	}
	const path = "/.well-known/acme-challenge/proof"
	probe(plain.ListenPort, "www.example.org", path, 200, "challenge-token")
	probe(plain.ListenPort, "other.example.org", path, 403, "not allowed")
	probe(plain.ListenPort, "manual.example.org", "/home", 200, "origin")
	settings.ACMEHTTPPort = siteFor(t, up.URL).ListenPort
	if err := m.SetSettings(settings); err != nil {
		t.Fatal(err)
	}
	probe(settings.ACMEHTTPPort, "www.example.org", path, 200, "challenge-token")
	probe(settings.ACMEHTTPPort, "www.example.org", "/home", 404, "")
	settings.ACMEStaging = false
	if err := m.SetSettings(settings); err != nil {
		t.Fatal(err)
	}
	if !a.retired.Load() || m.acme.Load().manager.Client.DirectoryURL != acme.LetsEncryptURL || string(m.acme.Load().cache) != filepath.Join(dir, "certs") {
		t.Fatal("staging/production isolation")
	}
	probe(plain.ListenPort, "www.example.org", path, 404, "")
	load(t, m, plain)
	if m.acme.Load().manager.HostPolicy(t.Context(), "www.example.org") == nil {
		t.Fatal("deleted domain allowed")
	}
}

func TestACMECachedTLSAndGate(t *testing.T) {
	m, _ := setup(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	defer up.Close()
	site := siteFor(t, up.URL)
	site.Domains = []string{"app.example.org"}
	site.AutoTLS, site.TLSEnabled = true, true
	site.CertPEM, site.KeyPEM = "ignored", "ignored"
	cfg := model.Settings{AutoTLSOpen: true, ACMEStaging: true, ACMEHTTPPort: siteFor(t, up.URL).ListenPort}
	if err := m.ReloadConfig([]model.Site{site}, cfg, t.TempDir(), nil); err != nil {
		t.Fatal(err)
	}
	a := m.acme.Load()
	host := site.Domains[0]
	if status := m.CertStatus(t.Context(), site); status.Status != "none" {
		t.Fatal(status)
	}
	expiry := time.Now().Add(90 * 24 * time.Hour)
	pair, roots := makeCachedPair(t, host, expiry)
	if err := a.cache.Put(t.Context(), host, pair); err != nil {
		t.Fatal(err)
	}
	if v := m.CertStatus(t.Context(), site); v.ExpiringSoon || v.Status != "active" || v.Issuer != "MoGate local test CA" || v.ExpiresAt != expiry.UTC().Format(time.RFC3339) {
		t.Fatal(v)
	}
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: host}}}
	if _, body := request(t, client, site, host, "/", ""); body != "ok" {
		t.Fatal(body)
	}
	cfg.AutoTLSOpen = false
	if err := m.SetSettings(cfg); err != nil {
		t.Fatal(err)
	}
	if a.manager.HostPolicy(t.Context(), host) == nil || m.acme.Load().manager.HostPolicy(t.Context(), host) == nil || len(m.Ports()) != 1 {
		t.Fatal("stale issuance policy")
	}
	if _, err := a.RoundTrip(httptest.NewRequest("GET", "http://example.invalid", nil)); !errors.Is(err, errACMEDenied) {
		t.Fatal("retired renewal allowed")
	}
	if _, body := request(t, client, site, host, "/", ""); body != "ok" {
		t.Fatal("cached cert unavailable", body)
	}
	if err := a.cache.Delete(t.Context(), host); err != nil {
		t.Fatal(err)
	}
	if _, err := m.acme.Load().certificate(&tls.ClientHelloInfo{ServerName: host}); err == nil {
		t.Fatal("cache miss triggered issuance with gate closed")
	}
	expired := time.Now().Add(-time.Minute)
	stale, _ := makeCachedPair(t, host, expired)
	if err := a.cache.Put(t.Context(), host, stale); err != nil {
		t.Fatal(err)
	}
	if v := m.CertStatus(t.Context(), site); !v.ExpiringSoon || v.Status != "error" || v.LastError == "" || v.ExpiresAt != expired.UTC().Format(time.RFC3339) {
		t.Fatal(v)
	}
}

// This local CA treats its test identifier as pre-authorized. Exercise the
// real autocert order, CSR, chain download and cache without public DNS or a
// connection to a third-party CA. HTTP-01 routing is tested separately.
func TestACMELocalOrder(t *testing.T) {
	m, _ := setup(t)
	site := siteFor(t, "http://127.0.0.1")
	site.AutoTLS, site.TLSEnabled = true, true
	site.Domains = []string{"order.example.org"}
	cfg := model.Settings{AutoTLSOpen: true, ACMEStaging: true, ACMEHTTPPort: siteFor(t, site.Upstream).ListenPort}
	if err := m.ReloadConfig([]model.Site{site}, cfg, t.TempDir(), nil); err != nil {
		t.Fatal(err)
	}
	a := m.acme.Load()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer := &x509.Certificate{Subject: pkix.Name{CommonName: "Local ACME issuer"}}
	var chain atomic.Pointer[[]byte]
	var orders atomic.Int32
	ca := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := "http://" + r.Host
		w.Header().Set("Replay-Nonce", rand.Text())
		switch r.URL.Path {
		case "/directory":
			fmt.Fprintf(w, `{"newNonce":%q,"newAccount":%q,"newOrder":%q}`, h+"/nonce", h+"/account", h+"/order")
		case "/nonce":
			w.WriteHeader(204)
		case "/account":
			w.Header().Set("Location", h+"/account/1")
			w.WriteHeader(201)
			io.WriteString(w, `{"status":"valid"}`)
		case "/order":
			orders.Add(1)
			if s := m.CertStatus(r.Context(), site); s.Status != "issuing" {
				t.Errorf("during order: %+v", s)
			}
			w.Header().Set("Location", h+"/order/1")
			w.WriteHeader(201)
			fmt.Fprintf(w, `{"status":"ready","finalize":%q}`, h+"/finalize")
		case "/finalize":
			var envelope struct{ Payload string }
			var body struct{ CSR string }
			if err := json.NewDecoder(r.Body).Decode(&envelope); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			payload, err := base64.RawURLEncoding.DecodeString(envelope.Payload)
			if err != nil || json.Unmarshal(payload, &body) != nil {
				t.Error("invalid finalize request")
				w.WriteHeader(400)
				return
			}
			der, err := base64.RawURLEncoding.DecodeString(body.CSR)
			if err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			csr, err := x509.ParseCertificateRequest(der)
			if err != nil || csr.CheckSignature() != nil || len(csr.DNSNames) != 1 || csr.DNSNames[0] != site.Domains[0] {
				t.Error("invalid CSR")
				w.WriteHeader(400)
				return
			}
			leaf := &x509.Certificate{SerialNumber: big.NewInt(7), DNSNames: csr.DNSNames, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour)}
			cert, err := x509.CreateCertificate(rand.Reader, leaf, issuer, csr.PublicKey, caKey)
			if err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			chain.Store(&cert)
			fmt.Fprintf(w, `{"status":"valid","certificate":%q}`, h+"/certificate")
		case "/certificate":
			pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: *chain.Load()})
		default:
			t.Errorf("unexpected CA request %s", r.URL.Path)
			w.WriteHeader(400)
		}
	}))
	defer ca.Close()
	a.manager.Client.DirectoryURL = ca.URL + "/directory"
	hello := &tls.ClientHelloInfo{ServerName: site.Domains[0], CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}}
	for range 2 {
		if _, err := a.certificate(hello); err != nil {
			t.Fatal(err)
		}
	}
	if s := m.CertStatus(t.Context(), site); s.Status != "active" || s.Issuer != "Local ACME issuer" || orders.Load() != 1 {
		t.Fatal(s, orders.Load())
	}
	if _, err := m.LocalLeaf(t.Context(), site, site.Domains[0]); err != nil {
		t.Fatal(err)
	}
}
