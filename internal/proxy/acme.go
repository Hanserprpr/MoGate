package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
	"mogate/internal/model"
)

const stagingDirectory = "https://acme-staging-v02.api.letsencrypt.org/directory"

type acmeState struct {
	open     bool
	domains  map[string]bool
	cache    autocert.DirCache
	manager  *autocert.Manager
	handler  http.Handler
	retired  atomic.Bool
	mu       sync.Mutex
	activity map[string]issuance
}

type issuance struct {
	pending   int
	lastError string
}

func prepareACME(old *acmeState, routes routingTable, s model.Settings, dir string) (*acmeState, error) {
	domains := make(map[string]bool)
	hosts := make(map[string]map[string]bool)
	for key, v := range routes {
		for host, r := range v.byName {
			// A wildcard route (or the single-site fallback) must never authorize
			// signing an arbitrary SNI. autocert doesn't implement DNS-01.
			if r.site.AutoTLS && !strings.Contains(host, "*") && net.ParseIP(host) == nil && strings.Contains(host, ".") {
				domains[host] = true
				if hosts[key.host] == nil {
					hosts[key.host] = make(map[string]bool)
				}
				hosts[key.host][host] = true
			}
		}
	}
	if s.AutoTLSOpen && len(domains) > 0 {
		port := s.ACMEHTTPPort
		if port == 0 {
			port = 80
		}
		for addr, names := range hosts {
			key := endpoint{addr, port}
			if v := routes[key]; v == nil {
				routes[key] = &vhosts{}
			} else if v.tlsEnabled {
				return nil, fmt.Errorf("acme_http_port %d is already configured for HTTPS", port)
			}
			routes[key].acmeHosts = names
		}
	}
	directory := acme.LetsEncryptURL
	path := filepath.Join(dir, "certs")
	if s.ACMEStaging {
		directory = stagingDirectory
		// Never serve a staging certificate or reuse its account in production.
		path = filepath.Join(path, "staging")
	}
	cache := autocert.DirCache(path)
	if old != nil && old.open == s.AutoTLSOpen && old.cache == cache && old.manager.Email == s.ACMEEmail && maps.Equal(old.domains, domains) {
		return old, nil
	}
	a := &acmeState{open: s.AutoTLSOpen, cache: cache, domains: domains, activity: make(map[string]issuance)}
	a.manager = &autocert.Manager{
		Cache: cache, Prompt: autocert.AcceptTOS, Email: s.ACMEEmail, HostPolicy: a.hostPolicy,
		Client: &acme.Client{DirectoryURL: directory, HTTPClient: &http.Client{Transport: a, Timeout: 30 * time.Second}},
	}
	a.handler = a.manager.HTTPHandler(http.NotFoundHandler())
	return a, nil
}

var errACMEDenied = errors.New("automatic certificate issuance is not allowed for this host")

func (a *acmeState) hostPolicy(_ context.Context, host string) error {
	if a.retired.Load() || !a.open || !a.domains[hostName(host)] {
		return errACMEDenied
	}
	return nil
}

// autocert background renewals don't consult HostPolicy. Disallow outgoing
// ACME requests from retired configurations as well as new handshakes.
func (a *acmeState) RoundTrip(r *http.Request) (*http.Response, error) {
	if !a.open || a.retired.Load() {
		if r.Body != nil {
			r.Body.Close()
		}
		return nil, errACMEDenied
	}
	return http.DefaultTransport.RoundTrip(r)
}

func (a *acmeState) certificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	host := hostName(hello.ServerName)
	if a == nil || a.retired.Load() || !a.domains[host] {
		return nil, errACMEDenied
	}
	if !a.open {
		// Closing the gate must not interrupt valid, already-issued HTTPS.
		return a.cached(context.Background(), host, hello)
	}
	if len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == acme.ALPNProto {
		return a.manager.GetCertificate(hello)
	}
	a.mu.Lock()
	v := a.activity[host]
	v.pending++
	a.activity[host] = v
	a.mu.Unlock()
	cert, err := a.manager.GetCertificate(hello)
	a.mu.Lock()
	v = a.activity[host]
	v.pending--
	v.lastError = ""
	if err != nil {
		v.lastError = err.Error()
	}
	a.activity[host] = v
	a.mu.Unlock()
	return cert, err
}

func (a *acmeState) cached(ctx context.Context, host string, hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	var failure error
	var invalid *tls.Certificate
	for _, suffix := range []string{"", "+rsa"} {
		data, err := a.cache.Get(ctx, host+suffix)
		if errors.Is(err, autocert.ErrCacheMiss) {
			continue
		}
		if err != nil {
			return nil, err
		}
		cert, err := tls.X509KeyPair(data, data)
		if err == nil {
			var leaf *x509.Certificate
			leaf, err = certificateLeaf(&cert)
			if err != nil && leaf != nil {
				invalid = &cert
			}
			if err == nil {
				err = leaf.VerifyHostname(host)
			}
			if err == nil && hello != nil {
				err = hello.SupportsCertificate(&cert)
			}
		}
		if err == nil {
			return &cert, nil
		}
		failure = err
	}
	if failure != nil {
		return invalid, failure
	}
	return nil, autocert.ErrCacheMiss
}

// LocalLeaf lets the built-in loopback test pin the site's certificate
// without starting an ACME order just to run a diagnostic.
func (m *Manager) LocalLeaf(ctx context.Context, site model.Site, host string) ([]byte, error) {
	if !site.AutoTLS {
		cert, err := tls.X509KeyPair([]byte(site.CertPEM), []byte(site.KeyPEM))
		if err != nil {
			return nil, err
		}
		return cert.Certificate[0], nil
	}
	a := m.acme.Load()
	host = hostName(host)
	if a == nil || !a.domains[host] {
		return nil, errACMEDenied
	}
	cert, err := a.cached(ctx, host, nil)
	if err != nil {
		return nil, err
	}
	return cert.Certificate[0], nil
}

func certificateLeaf(cert *tls.Certificate) (*x509.Certificate, error) {
	leaf := cert.Leaf
	if leaf == nil {
		var err error
		leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, err
		}
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return leaf, errors.New("certificate is outside its validity period")
	}
	return leaf, nil
}

type CertStatus struct {
	ExpiringSoon bool   `json:"cert_expiring_soon"`
	AutoTLS      bool   `json:"auto_tls"`
	Status       string `json:"cert_status"`
	Issuer       string `json:"cert_issuer"`
	ExpiresAt    string `json:"cert_expires_at"`
	LastError    string `json:"last_error"`
}

func (s CertStatus) Apply(site *model.Site) {
	site.CertExpiringSoon = s.ExpiringSoon
	site.CertStatus, site.CertIssuer, site.CertExpiresAt = s.Status, s.Issuer, s.ExpiresAt
}

func (s *CertStatus) inspect(cert *tls.Certificate, kind string) {
	leaf, err := certificateLeaf(cert)
	if leaf != nil {
		s.Issuer = leaf.Issuer.CommonName
		if s.Issuer == "" {
			s.Issuer = leaf.Issuer.String()
		}
		s.ExpiresAt = leaf.NotAfter.UTC().Format(time.RFC3339)
	}
	s.Status = kind
	if err != nil {
		s.Status = "error"
		s.LastError = err.Error()
	}
}

// CertStatus is read-only. Viewing the dashboard must never initiate ACME.
func (m *Manager) CertStatus(ctx context.Context, site model.Site) CertStatus {
	status := m.localCertStatus(ctx, site)
	if expiry, err := time.Parse(time.RFC3339, status.ExpiresAt); err == nil {
		days := m.settings.Load().CertExpiryAlertDays
		if days <= 0 {
			days = 14
		}
		status.ExpiringSoon = !expiry.After(time.Now().AddDate(0, 0, days))
	}
	return status
}

func (m *Manager) localCertStatus(ctx context.Context, site model.Site) CertStatus {
	result := CertStatus{AutoTLS: site.AutoTLS, Status: "none"}
	if !site.AutoTLS {
		if site.CertPEM == "" && site.KeyPEM == "" {
			return result
		}
		cert, err := tls.X509KeyPair([]byte(site.CertPEM), []byte(site.KeyPEM))
		if err != nil {
			result.Status = "error"
			result.LastError = err.Error()
			return result
		}
		result.inspect(&cert, "manual")
		return result
	}
	a := m.acme.Load()
	if a == nil {
		return result
	}
	// A site can have multiple independently issued certificates. Surface
	// failures even if another host has a valid leaf, and otherwise show
	// the nearest expiration among certificates already in the cache.
	var earliest time.Time
	for _, name := range site.Domains {
		host := hostName(strings.TrimSpace(name))
		if strings.ContainsAny(host, "*/\\") || !strings.Contains(host, ".") || net.ParseIP(host) != nil {
			continue
		}
		cert, err := a.cached(ctx, host, nil)
		if err == nil {
			leaf, _ := certificateLeaf(cert)
			if earliest.IsZero() || leaf.NotAfter.Before(earliest) {
				state := result.Status
				result.inspect(cert, "active")
				if state == "error" || state == "issuing" {
					result.Status = state
				}
				earliest = leaf.NotAfter
			}
			continue
		}
		a.mu.Lock()
		state := a.activity[host]
		a.mu.Unlock()
		if state.pending > 0 {
			if result.Status != "error" {
				result.Status = "issuing"
			}
			continue
		}
		if state.lastError != "" || !errors.Is(err, autocert.ErrCacheMiss) {
			result.Status, result.LastError = "error", err.Error()
			if cert != nil {
				leaf, _ := certificateLeaf(cert)
				if leaf != nil && (earliest.IsZero() || leaf.NotAfter.Before(earliest)) {
					result.inspect(cert, "error")
					earliest = leaf.NotAfter
				}
			}
			if state.lastError != "" {
				result.LastError = state.lastError
			}
		}
	}
	return result
}
