package proxy

import (
	"bytes"
	"crypto/tls"
	"errors"
	"net/http"
	"strings"
)

// Only the built-in echo may use this transport. A custom admin certificate
// can name a public DNS name even when the proxy connects to a loopback IP.
type adminEcho struct {
	host, alias string
	transport   *http.Transport
}

// SetAdminEcho is called before the first reload. Keep old HTTP demo URLs
// working after enabling HTTPS, without changing the user's saved policy.
func (m *Manager) SetAdminEcho(actual, configured string, leaf []byte) {
	tr := m.transport.Clone()
	tr.TLSClientConfig = &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // Pin the exact admin leaf instead of PKI/DNS verification.
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || !bytes.Equal(cs.PeerCertificates[0].Raw, leaf) {
				return errors.New("unexpected control-plane certificate")
			}
			return nil
		},
	}
	m.echo = &adminEcho{strings.TrimPrefix(actual, "https://"), strings.TrimPrefix(configured, "https://"), tr}
}

func (a *adminEcho) bind(pool *upstreamPool) bool {
	matched := false
	for i := range pool.all.nodes {
		node := &pool.all.nodes[i]
		if (node.target.Host == a.host || node.target.Host == a.alias) && strings.TrimSuffix(node.target.Path, "/") == "/internal/echo" {
			node.echo = true
			node.target.Scheme, node.target.Host = "https", a.host
			node.probe = "https://" + a.host + "/internal/echo"
			matched = true
		}
	}
	return matched
}

type echoTransport struct {
	*adminEcho
	normal http.RoundTripper
}

func (tr echoTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme == "https" && r.URL.Host == tr.host && r.URL.Path == "/internal/echo" {
		return tr.transport.RoundTrip(r)
	}
	return tr.normal.RoundTrip(r)
}
