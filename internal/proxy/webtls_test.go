package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"mogate/internal/model"
)

func testClientIdentity(t *testing.T) (string, tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Local client CA"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Local client"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter}
	clientDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &client.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), tls.Certificate{Certificate: [][]byte{clientDER}, PrivateKey: client}
}

func TestWebClientMTLSAndRotation(t *testing.T) {
	m, _ := setup(t)
	m.bindHost = "127.0.0.1"
	site := siteFor(t, localOrigin(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "authorized") }))
	pair, roots := makeCachedPair(t, "app.local", time.Now().Add(time.Hour))
	ca, client := testClientIdentity(t)
	site.TLSEnabled, site.HTTP3Enabled, site.CertPEM, site.KeyPEM = true, true, string(pair), string(pair)
	site.Web = &model.WebConfig{HTTP2: true, ClientCAPEM: ca}
	plain := site
	plain.ID = "plain"
	plain.Domains = []string{"public.local"}
	plain.Web = &model.WebConfig{HTTP2: true}
	public, publicRoots := makeCachedPair(t, "public.local", time.Now().Add(time.Hour))
	plain.CertPEM, plain.KeyPEM = string(public), string(public)
	load(t, m, site, plain)
	url := fmt.Sprintf("https://127.0.0.1:%d/", site.ListenPort)
	config := &tls.Config{RootCAs: roots, ServerName: "app.local", Certificates: []tls.Certificate{client}}
	for _, proto := range []int{1, 2, 3} {
		makeClient := func(cfg *tls.Config) *http.Client {
			c := &http.Client{Timeout: 4 * time.Second}
			if proto == 3 {
				tr := &http3.Transport{TLSClientConfig: cfg}
				t.Cleanup(func() { tr.Close() })
				c.Transport = tr
			} else {
				tr := &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: proto == 2}
				c.Transport = tr
				t.Cleanup(tr.CloseIdleConnections)
			}
			return c
		}
		anonymous := config.Clone()
		anonymous.Certificates = nil
		if resp, err := makeClient(anonymous).Get(url); err == nil {
			resp.Body.Close()
			t.Fatalf("HTTP/%d accepted a connection without a client certificate: %d", proto, resp.StatusCode)
		}
		check := func(c *http.Client, host string, code int) {
			t.Helper()
			resp, body := request(t, c, site, host, "/", "")
			if resp.ProtoMajor != proto || resp.StatusCode != code || code == 200 && body != "authorized" {
				t.Fatalf("HTTP/%d host %q want %d, got %s %d %s", proto, host, code, resp.Proto, resp.StatusCode, body)
			}
		}
		protected := makeClient(config.Clone())
		check(protected, "app.local", 200)
		public := makeClient(&tls.Config{RootCAs: publicRoots, ServerName: "public.local"})
		check(public, "public.local", 200)
		// A public connection may carry another Host on the same port.
		check(public, "app.local", 403)
		// Existing long-lived connections must honor changed trust roots.
		next := site
		rotated, _ := testClientIdentity(t)
		next.Web = &model.WebConfig{HTTP2: true, ClientCAPEM: rotated}
		load(t, m, next, plain)
		check(protected, "app.local", 403)
		load(t, m, site, plain)
	}
}

func TestWebSeparateHTTPRedirect(t *testing.T) {
	m, _ := setup(t)
	site := siteFor(t, "http://127.0.0.1:1")
	plain := siteFor(t, "")
	pair, _ := makeCachedPair(t, "app.local", time.Now().Add(time.Hour))
	site.TLSEnabled, site.ForceHTTPS = true, true
	site.CertPEM, site.KeyPEM = string(pair), string(pair)
	site.Web = &model.WebConfig{RedirectPort: plain.ListenPort, RedirectCode: 308}
	load(t, m, site)
	h, _ := fetchPath(t, plain, "POST", "/docs/a%2Fb?p=1", 308)
	if loc := h.Get("Location"); loc != fmt.Sprintf("https://app.local:%d/docs/a%%2Fb?p=1", site.ListenPort) {
		t.Fatalf("redirected to %q", loc)
	}
	plain.Domains = []string{"unrelated.local"}
	fetchPath(t, plain, "GET", "/", 404)
}
