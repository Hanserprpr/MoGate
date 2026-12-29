package proxy

import (
	"errors"
	"net"
	"net/http"

	"mogate/internal/model"
)

const selfTestHeader = "X-MoGate-Self-Test"

type localProbe struct {
	site, host, uri, vector string
}

// MarkSelfTest binds the control plane's request to a single use on this
// manager. Neither a trusted proxy on loopback nor a matching public path
// alone may mark an event as an exercise or reveal hidden engine headers.
func (m *Manager) MarkSelfTest(r *http.Request, site, vector string) func() {
	token := model.NewID("probe")
	m.selfTests.Store(token, localProbe{site, r.Host, r.URL.RequestURI(), vector})
	r.Header.Set(selfTestHeader, token)
	return func() { m.selfTests.Delete(token) }
}

func (m *Manager) consumeSelfTest(site string, r *http.Request, ip string) (bool, error) {
	if r.URL.Path != "/__mogate_selftest__" || r.Header.Get(selfTestHeader) == "" {
		return false, nil
	}
	value, ok := m.selfTests.LoadAndDelete(r.Header.Get(selfTestHeader))
	if !ok {
		return false, nil
	}
	probe := value.(localProbe)
	// Restore the diagnostic value before inspection, logging or capture.
	r.Header.Set(selfTestHeader, probe.vector)
	peer, _, _ := net.SplitHostPort(r.RemoteAddr)
	if r.Method != http.MethodGet || probe.site != site || probe.host != r.Host || probe.uri != r.URL.RequestURI() ||
		!net.ParseIP(peer).IsLoopback() || !net.ParseIP(ip).IsLoopback() {
		return false, errors.New("unexpected self-test request")
	}
	return true, nil
}
