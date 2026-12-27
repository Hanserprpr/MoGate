package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"strings"

	"mogate/internal/model"
)

func originTLS(s model.Site) model.OriginTLS {
	if s.Web == nil {
		return model.OriginTLS{}
	}
	return s.Web.OriginTLS
}

func (r *route) prepareTLS() error {
	if r.site.Web == nil {
		return nil
	}
	o := originTLS(r.site)
	for _, value := range []string{r.site.Web.ClientCAPEM, o.CAPEM, o.CertPEM} {
		if strings.Contains(value, "PRIVATE KEY-----") {
			return errors.New("CA 和公钥证书栏不可包含私钥，请分开填写")
		}
	}
	if ca := r.site.Web.ClientCAPEM; ca != "" {
		if !r.site.TLSEnabled && !r.site.AutoTLS {
			return errors.New("客户端双向认证需要 HTTPS")
		}
		r.clientCAs = x509.NewCertPool()
		if !r.clientCAs.AppendCertsFromPEM([]byte(ca)) {
			return errors.New("客户端 CA 证书无效")
		}
	}
	if o == (model.OriginTLS{}) {
		return nil
	}
	if strings.ContainsAny(o.ServerName, "\t\n\r \\/@?#*") || len(o.ServerName) > 253 {
		return errors.New("上游 SNI 无效")
	}
	cfg := &tls.Config{ServerName: o.ServerName, MinVersion: tls.VersionTLS12}
	if o.CAPEM != "" {
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM([]byte(o.CAPEM)) {
			return errors.New("上游 CA 证书无效")
		}
	}
	if o.KeyPEM != "" || o.CertPEM != "" {
		cert, err := tls.X509KeyPair([]byte(o.CertPEM), []byte(o.KeyPEM))
		if err != nil {
			return errors.New("上游客户端证书与私钥缺失或不匹配。调整节点、信任设置或新增 HTTPS 回源地址后请重新填写私钥")
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	r.originTLS = cfg
	return nil
}

// Select the CA by SNI during the handshake. The per-request check below
// also handles connection reuse, HTTP/2 coalescing and live CA rotation.
func (m *Manager) tlsConfig(hosts func() *vhosts, h3 bool, protocols []string) *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: protocols}
	if h3 {
		cfg.MinVersion = tls.VersionTLS13
	}
	cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return m.certificate(hosts(), hello, h3) }
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		v := hosts()
		if v == nil {
			return nil, errors.New("listener disabled")
		}
		r := v.match(hello.ServerName)
		if r == nil || r.clientCAs == nil {
			return nil, nil
		}
		// An ACME TLS-ALPN challenge never reaches the HTTP dispatcher.
		if r.site.AutoTLS && len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == "acme-tls/1" {
			return nil, nil
		}
		child := cfg.Clone()
		child.GetConfigForClient = nil
		child.ClientCAs = r.clientCAs
		child.ClientAuth = tls.RequireAndVerifyClientCert
		child.SessionTicketsDisabled = true
		return child, nil
	}
	return cfg
}

func (r *route) acceptsClient(req *http.Request) bool {
	if r.clientCAs == nil {
		return true
	}
	if req.TLS == nil || len(req.TLS.PeerCertificates) == 0 {
		return false
	}
	intermediates := x509.NewCertPool()
	for _, cert := range req.TLS.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	_, err := req.TLS.PeerCertificates[0].Verify(x509.VerifyOptions{
		Roots: r.clientCAs, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	return err == nil
}
