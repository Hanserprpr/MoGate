package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"mogate/internal/config"
)

func certSHA256(certDER []byte) string {
	sum := sha256.Sum256(certDER)
	return hex.EncodeToString(sum[:])
}

func adminCertificate(cfg config.Config) (tls.Certificate, error) {
	if !cfg.AdminTLSSelfSigned {
		return tls.LoadX509KeyPair(cfg.AdminTLSCert, cfg.AdminTLSKey)
	}
	dir := filepath.Join(cfg.DataDir, "admin-tls")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return tls.Certificate{}, err
	}
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	names := []string{"localhost"}
	ips := []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
	addIP := func(ip net.IP) {
		if !ip.IsUnspecified() && !slices.ContainsFunc(ips, ip.Equal) {
			ips = append(ips, ip)
		}
	}
	host, _, _ := net.SplitHostPort(cfg.AdminAddr)
	host, _, _ = strings.Cut(host, "%")
	if ip := net.ParseIP(host); ip != nil {
		addIP(ip)
	} else if host != "" && host != "localhost" {
		names = append(names, host)
	}
	addrs, _ := net.InterfaceAddrs()
	for _, addr := range addrs {
		if network, ok := addr.(*net.IPNet); ok {
			addIP(network.IP)
		}
	}
	now := time.Now()
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	var key *ecdsa.PrivateKey
	if err == nil {
		var ok bool
		key, ok = pair.PrivateKey.(*ecdsa.PrivateKey)
		if !ok || key.Curve != elliptic.P256() {
			return tls.Certificate{}, errors.New("expected an ECDSA P-256 key in admin-tls")
		}
		if err := os.Chmod(keyFile, 0600); err != nil {
			return tls.Certificate{}, err
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return tls.Certificate{}, err
		}
		valid := !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter)
		for _, name := range names {
			valid = valid && leaf.VerifyHostname(name) == nil
		}
		for _, ip := range ips {
			valid = valid && leaf.VerifyHostname(ip.String()) == nil
		}
		if valid {
			return pair, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return tls.Certificate{}, err
	}

	// Renew with the existing key so replacing the certificate is atomic.
	if key == nil {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, err
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return tls.Certificate{}, err
		}
		if err := writePEM(keyFile, "PRIVATE KEY", keyDER); err != nil {
			return tls.Certificate{}, err
		}
	}
	template := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "MoGate Control Plane"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(1, 0, 0),
		DNSNames: names, IPAddresses: ips,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := writePEM(certFile, "CERTIFICATE", der); err != nil {
		return tls.Certificate{}, err
	}
	return tls.LoadX509KeyPair(certFile, keyFile)
}

func writePEM(path, kind string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".pem-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = pem.Encode(f, &pem.Block{Type: kind, Bytes: data})
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
