// Package proxy hosts the WAF's HTTP and HTTPS data-plane listeners.
package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme"
	"mogate/internal/engine"
	"mogate/internal/engine/challenge"
	"mogate/internal/engine/coraza"
	"mogate/internal/engine/ipfilter"
	"mogate/internal/engine/waitingroom"
	"mogate/internal/model"
)

// Sink methods run on the request path and must not wait for disk or clients.
type Sink interface {
	Record(siteID string, blocked bool, latency time.Duration)
	Publish(model.AttackEvent)
}

type Manager struct {
	bindHost     string
	connections  connLimiter
	pipeline     *engine.Pipeline
	rooms        *waitingroom.Manager
	dlpStats     dlpCounters
	acme         atomic.Pointer[acmeState]
	dataDir      string
	sites        []model.Site
	sink         Sink
	echo         *adminEcho
	transport    *http.Transport
	rpcTransport *http.Transport
	routes       atomic.Pointer[routingTable]
	settings     atomic.Pointer[model.Settings]
	resolver     atomic.Pointer[RealIPResolver]
	monitors     map[*upstreamPool]context.CancelFunc
	probeSlots   chan struct{}
	probes       sync.WaitGroup
	mu           sync.Mutex
	listeners    map[int]*listener
	http3        map[int]*h3Listener
	draining     map[*http.Server]struct{}
	closed       bool
}

// A per-process Via pseudonym detects circular upstream configurations,
// including chains across different site ports and DNS aliases.
var via = "1.1 " + model.NewID("mogate")

type routingTable map[int]*vhosts

type vhosts struct {
	byName     map[string]*route
	only       *route
	tlsEnabled bool
	h3Enabled  bool
	inspectRPC bool
}

type originalPathKey struct{}

type route struct {
	dlpStats         *dlpCounters
	hideEngine       bool
	maintenanceAllow ipfilter.Filter
	maintenancePages map[string]string
	site             model.Site
	cert             *tls.Certificate
	proxy            *httputil.ReverseProxy
	pool             *upstreamPool
}

// NewLoopback keeps every data-plane listener local, including after reloads.
func NewLoopback(p *engine.Pipeline, sink Sink) *Manager {
	m := New(p, sink)
	m.bindHost = "127.0.0.1"
	return m
}

func New(p *engine.Pipeline, sink Sink) *Manager {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.MaxIdleConnsPerHost = 16
	tr.ResponseHeaderTimeout = 30 * time.Second
	tr.DisableCompression = true
	m := &Manager{
		pipeline: p, sink: sink, transport: tr, rooms: waitingroom.New(), dataDir: "data",
		monitors: make(map[*upstreamPool]context.CancelFunc), probeSlots: make(chan struct{}, 16),
		listeners: make(map[int]*listener), draining: make(map[*http.Server]struct{}),
	}
	m.routes.Store(&routingTable{})
	settings := model.Settings{ACMEHTTPPort: 80, ACMEStaging: true, MaxConnsPerIP: 128}
	model.NormalizeSettings(&settings)
	resolver, _ := NewRealIPResolver(settings)
	m.settings.Store(&settings)
	m.resolver.Store(resolver)
	return m
}

func (m *Manager) SetSettings(s model.Settings) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reloadLocked(m.sites, s, m.dataDir, nil)
}

func (m *Manager) WaitingRoomStats(site model.Site) model.WaitingRoomStats {
	return m.rooms.Stats(site)
}
func (m *Manager) ClearWaitingRoom(id string) { m.rooms.Clear(id) }

func (m *Manager) Ports() []int {
	t := *m.routes.Load()
	ports := make([]int, 0, len(t))
	for p := range t {
		ports = append(ports, p)
	}
	slices.Sort(ports)
	return ports
}

func hostName(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
}

func (v *vhosts) match(host string) *route {
	if v.only != nil {
		return v.only
	}
	name := hostName(host)
	if target := v.byName[name]; target != nil {
		return target
	}
	// Most-specific wildcard wins, independent of site insertion order.
	for {
		_, suffix, ok := strings.Cut(name, ".")
		if !ok {
			break
		}
		if target := v.byName["*."+suffix]; target != nil {
			return target
		}
		name = suffix
	}
	return v.byName["*"]
}

func ValidateSite(site model.Site) error {
	_, err := compile(site, nil)
	return err
}

func compile(site model.Site, tr http.RoundTripper) (*route, error) {
	model.NormalizeSite(&site)
	if err := validateGateway(site); err != nil {
		return nil, err
	}
	if err := validateSitePolicies(site); err != nil {
		return nil, err
	}
	if err := coraza.ValidateOverride(site.CRSOverride); err != nil {
		return nil, err
	}
	if site.ListenPort < 1 || site.ListenPort > 65535 {
		return nil, errors.New("invalid listen_port")
	}
	if !model.ValidSiteMode(site.Mode) {
		return nil, errors.New("invalid mode")
	}
	if len(site.Domains) == 0 {
		return nil, errors.New("domains required")
	}
	site.Domains = slices.Clone(site.Domains)
	site.DynamicEncrypt.ExcludePaths = slices.Clone(site.DynamicEncrypt.ExcludePaths)
	for i, domain := range site.Domains {
		name := hostName(strings.TrimSpace(domain))
		if name == "" || len(name) > 253 || strings.ContainsAny(name, " \r\n\t/?#@\\") ||
			(strings.Contains(domain, ":") && net.ParseIP(name) == nil) ||
			(name != "*" && strings.Contains(strings.TrimPrefix(name, "*."), "*")) {
			return nil, fmt.Errorf("invalid domain %q", domain)
		}
		site.Domains[i] = name
	}
	pool, err := newUpstreamPool(site)
	if err != nil {
		return nil, err
	}
	r := &route{site: site, pool: pool}
	if err := r.prepareMaintenance(); err != nil {
		return nil, err
	}
	if site.TLSEnabled && !site.AutoTLS {
		cert, err := tls.X509KeyPair([]byte(site.CertPEM), []byte(site.KeyPEM))
		if err != nil {
			return nil, fmt.Errorf("invalid TLS certificate or key: %w", err)
		}
		r.cert = &cert
	}
	r.proxy = &httputil.ReverseProxy{
		Transport: tr,
		Rewrite: func(p *httputil.ProxyRequest) {
			if site.DynamicEncrypt.Enabled {
				p.Out = p.Out.WithContext(context.WithValue(p.Out.Context(), originalPathKey{}, p.In.URL.Path))
			}
			waitingroom.StripCookies(p.Out.Header)
			stripPassCookie(p.Out.Header)
			if site.Mode != "bypass" {
				// ReverseProxy restores protocol upgrades before calling Rewrite.
				stripDisallowedUpgrade(p.Out.Header)
				if site.WSGRPCInspect && strings.EqualFold(p.Out.Header.Get("Upgrade"), "websocket") {
					// Negotiate plain RFC 6455 frames for inspection.
					p.Out.Header.Del("Sec-WebSocket-Extensions")
				}
				if site.DLP.Enabled {
					// Inspect complete values even when a range splits a secret.
					p.Out.Header.Del("Range")
					p.Out.Header.Del("If-Range")
				}
				if site.DLP.Enabled || site.DynamicEncrypt.Enabled {
					limitDLPEncoding(p.Out.Header)
				}
			}
			ip := clientIP(p.In)
			node := r.pool.pick(ip)
			p.SetURL(node.target)
			p.SetXForwarded()
			p.Out.Header.Add("Via", via)
			p.Out.Header.Set("X-Real-IP", ip)
			p.Out.Header.Set("X-Forwarded-For", ip)
			p.Out.Header.Del("X-MoGate-Original-Path")
			if node.echo {
				// Never let a supplied path select another control-plane endpoint.
				p.Out.URL.Path, p.Out.URL.RawPath = "/internal/echo", ""
				p.Out.Header.Set("X-MoGate-Original-Path", p.In.URL.EscapedPath())
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			// An upstream 403 is not a WAF verdict, even during a self-test.
			for _, key := range []string{"X-MoGate-Engine", "X-MoGate-Rule-ID", "X-MoGate-Event-ID", "X-MoGate-DLP", "X-MoGate-Dynamic-Protect", "X-MoGate-Mode"} {
				resp.Header.Del(key)
			}
			applySecurityHeaders(resp, site)
			if site.TLSEnabled && site.HTTP3Enabled {
				resp.Header.Del("Alt-Svc")
			}
			err := inspectDLP(resp, site, r.dlpStats)
			mark := resp.Header.Get("X-MoGate-DLP")
			if r.hideEngine {
				resp.Header.Del("X-MoGate-DLP")
			}
			if err != nil || mark == "blocked" || mark == "blocked-strict" {
				return err
			}
			path, _ := resp.Request.Context().Value(originalPathKey{}).(string)
			return protectResponse(resp, site, path)
		},
	}
	return r, nil
}

// Only a single, unambiguous WebSocket upgrade may open a tunnel.
func stripDisallowedUpgrade(h http.Header) {
	values := h.Values("Upgrade")
	if len(values) == 0 {
		return
	}
	if upgrade := strings.TrimSpace(values[0]); len(values) == 1 && strings.EqualFold(upgrade, "websocket") {
		if upgrade != values[0] {
			h.Set("Upgrade", upgrade)
		}
		return
	}
	h.Del("Upgrade")
	h.Del("HTTP2-Settings")
	lines := h.Values("Connection")
	h.Del("Connection")
	for _, line := range lines {
		var keep []string
		for token := range strings.SplitSeq(line, ",") {
			token = strings.TrimSpace(token)
			if token != "" && !strings.EqualFold(token, "upgrade") {
				keep = append(keep, token)
			}
		}
		if len(keep) > 0 {
			h.Add("Connection", strings.Join(keep, ", "))
		}
	}
}

// Preserve the original syntax and order of application cookies.
func stripPassCookie(h http.Header) {
	lines := h.Values("Cookie")
	if !slices.ContainsFunc(lines, func(line string) bool {
		return strings.Contains(line, challenge.CookieName) || strings.Contains(line, "__mogate_site_auth_")
	}) {
		return
	}
	h.Del("Cookie")
	for _, line := range lines {
		parts := strings.Split(line, ";")
		parts = slices.DeleteFunc(parts, func(part string) bool {
			name, _, _ := strings.Cut(part, "=")
			return strings.TrimSpace(name) == challenge.CookieName || strings.HasPrefix(strings.TrimSpace(name), "__mogate_site_auth_")
		})
		if len(parts) > 0 {
			h.Add("Cookie", strings.TrimSpace(strings.Join(parts, ";")))
		}
	}
}

func (t routingTable) add(r *route) error {
	port := r.site.ListenPort
	v := t[port]
	if v == nil {
		v = &vhosts{byName: make(map[string]*route), only: r, tlsEnabled: r.site.TLSEnabled}
		t[port] = v
	} else {
		if v.tlsEnabled != r.site.TLSEnabled {
			return fmt.Errorf("port %d cannot mix HTTP and HTTPS", port)
		}
		v.only = nil
	}
	v.h3Enabled = v.h3Enabled || r.site.TLSEnabled && r.site.HTTP3Enabled
	v.inspectRPC = v.inspectRPC || r.site.WSGRPCInspect
	for _, name := range r.site.Domains {
		if prev := v.byName[name]; prev != nil && prev != r {
			return fmt.Errorf("duplicate domain %q on port %d", name, port)
		}
		v.byName[name] = r
	}
	return nil
}

// Reload validates the entire snapshot and binds all new sockets before
// publishing it. Existing ports keep their sockets, even across TLS changes.
func (m *Manager) Reload(sites []model.Site) error {
	return m.ReloadWithPolicy(sites, nil)
}

// ReloadWithPolicy commits prepared engine state after all binds succeed,
// before serving any requests on a new port. commit must not call Manager methods that take mu.
func (m *Manager) ReloadWithPolicy(sites []model.Site, commit func()) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reloadLocked(sites, *m.settings.Load(), m.dataDir, func() error {
		if commit != nil {
			commit()
		}
		return nil
	})
}

// ReloadConfig binds all prospective listeners before committing persistent
// changes. A failed bind or save leaves the old policy and listeners live.
func (m *Manager) ReloadConfig(sites []model.Site, settings model.Settings, dataDir string, commit func() error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reloadLocked(sites, settings, dataDir, commit)
}

func (m *Manager) reloadLocked(sites []model.Site, settings model.Settings, dataDir string, commit func() error) error {
	if m.closed {
		return http.ErrServerClosed
	}
	model.NormalizeSettings(&settings)
	settings.TrustedProxies = slices.Clone(settings.TrustedProxies)
	resolver, err := NewRealIPResolver(settings)
	if err != nil {
		return err
	}
	probes := make(map[*upstreamPool]bool)
	next := make(routingTable)
	var rpcTransport *http.Transport
	for _, site := range sites {
		if !site.Enabled {
			continue
		}
		r, err := compile(site, m.transport)
		if err != nil {
			return fmt.Errorf("site %s: %w", site.ID, err)
		}
		r.dlpStats = &m.dlpStats
		r.hideEngine = settings.HideEngineHeaders
		if r.site.WSGRPCInspect {
			if rpcTransport == nil {
				rpcTransport = m.rpcTransport
				if rpcTransport == nil {
					rpcTransport = m.transport.Clone()
					rpcTransport.Protocols = &http.Protocols{}
					rpcTransport.Protocols.SetUnencryptedHTTP2(true)
				}
			}
			r.proxy.Transport = grpcTransport{m.transport, rpcTransport}
		}
		if m.echo != nil && m.echo.bind(r.pool) {
			r.proxy.Transport = echoTransport{m.echo, r.proxy.Transport}
		}
		if old := m.routes.Load().poolFor(r.site); old != nil {
			r.pool = old
		}
		if r.site.HealthCheck.Enabled {
			probes[r.pool] = true
		}
		if err := next.add(r); err != nil {
			return err
		}
	}
	a, err := prepareACME(m.acme.Load(), next, settings, dataDir)
	if err != nil {
		return err
	}
	newH3, err := m.bindH3(next)
	if err != nil {
		return err
	}
	newListeners := make(map[int]*listener)
	defer func() {
		for _, h := range newH3 {
			h.conn.Close()
		}
		for _, l := range newListeners {
			l.Close()
		}
	}()
	timeout := time.Duration(settings.SlowHeaderTimeoutSec) * time.Second
	for port, v := range next {
		old := m.listeners[port]
		if old != nil && old.server.ReadHeaderTimeout == timeout && (old.server.Protocols != nil) == v.inspectRPC {
			continue
		}
		ln, err := proxySocket(net.JoinHostPort(m.bindHost, strconv.Itoa(port)), old)
		if err != nil {
			return err
		}
		var protocols *http.Protocols
		if v.inspectRPC {
			protocols = &http.Protocols{}
			protocols.SetHTTP1(true)
			protocols.SetHTTP2(true)
			protocols.SetUnencryptedHTTP2(true)
		}
		newListeners[port] = &listener{
			Listener: ln, manager: m, port: port,
			ready: make(chan acceptResult), done: make(chan struct{}),
			server: &http.Server{
				Protocols:         protocols,
				Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { m.serve(port, w, r) }),
				ConnContext:       fingerprintContext,
				ConnState:         framingState,
				ReadHeaderTimeout: timeout, ReadTimeout: 60 * time.Second,
				IdleTimeout: 60 * time.Second, MaxHeaderBytes: maxProxyHeaderBytes,
			},
		}
	}
	if commit != nil {
		if err := commit(); err != nil {
			return err
		}
	}
	m.dataDir = dataDir
	m.sites = slices.Clone(sites)
	for i := range m.sites {
		model.NormalizeSite(&m.sites[i])
		m.sites[i].Domains = slices.Clone(sites[i].Domains)
		m.sites[i].DynamicEncrypt.ExcludePaths = slices.Clone(sites[i].DynamicEncrypt.ExcludePaths)
	}
	m.settings.Store(&settings)
	m.resolver.Store(resolver)
	if prev := m.acme.Swap(a); prev != nil && prev != a {
		prev.retired.Store(true)
	}
	m.rooms.Retain(sites)
	if m.rpcTransport != nil && rpcTransport == nil {
		m.rpcTransport.CloseIdleConnections()
	}
	m.rpcTransport = rpcTransport
	m.routes.Store(&next)
	m.commitH3(next, newH3)
	newH3 = nil
	m.syncProbes(probes)
	for port, l := range newListeners {
		if old := m.listeners[port]; old != nil {
			m.retire(old)
		}
		m.listeners[port] = l
		go l.run()
	}
	newListeners = nil
	for port, l := range m.listeners {
		if next[port] == nil {
			delete(m.listeners, port)
			m.retire(l)
		}
	}
	return nil
}

// Select TLS once per new connection. Requests on an existing connection
// still consult the latest routing table on every request.
type listener struct {
	net.Listener
	port      int
	server    *http.Server
	manager   *Manager
	closeOnce sync.Once
	ready     chan acceptResult
	done      chan struct{}
}

func (l *listener) Close() (err error) {
	l.closeOnce.Do(func() { close(l.done); err = l.Listener.Close() })
	return err
}

type acceptResult struct {
	conn net.Conn
	err  error
}

func (l *listener) Accept() (net.Conn, error) {
	select {
	case r := <-l.ready:
		return r.conn, r.err
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *listener) deliver(c net.Conn, err error) {
	select {
	case l.ready <- acceptResult{c, err}:
	case <-l.done:
		if c != nil {
			c.Close()
		}
	}
}

// Negotiate ALPN concurrently so a stalled TLS peer cannot block Accept.
// net/http needs the concrete *tls.Conn for its native HTTP/2 dispatcher.
func (l *listener) acceptLoop() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for {
		raw, err := l.Listener.Accept()
		if err != nil {
			l.deliver(nil, err)
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				continue
			}
			return
		}
		c := l.manager.connections.admit(raw, l.manager.settings.Load().MaxConnsPerIP)
		if c == nil {
			raw.Close()
			continue
		}
		v := (*l.manager.routes.Load())[l.port]
		if v != nil && v.tlsEnabled {
			protos := []string{"http/1.1", acme.ALPNProto}
			if v.inspectRPC {
				protos = []string{"h2", "http/1.1", acme.ALPNProto}
			}
			tc := tls.Server(&helloConn{Conn: c}, &tls.Config{
				MinVersion: tls.VersionTLS12,
				NextProtos: protos,
				GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
					return l.manager.certificate(v, hello, false)
				},
			})
			go l.negotiate(ctx, tc)
		} else {
			l.deliver(newFramingConn(c), nil)
		}
	}
}

func (l *listener) negotiate(ctx context.Context, tc *tls.Conn) {
	timeout := l.server.ReadHeaderTimeout
	if timeout <= 0 || timeout > l.server.ReadTimeout {
		timeout = l.server.ReadTimeout
	}
	tc.SetDeadline(time.Now().Add(timeout))
	if err := tc.HandshakeContext(ctx); err != nil {
		// Preserve net/http's diagnostic for cleartext on an HTTPS port.
		if e, ok := err.(tls.RecordHeaderError); ok && e.Conn != nil {
			switch string(e.RecordHeader[:]) {
			case "GET /", "HEAD ", "POST ", "PUT /", "OPTIO":
				fmt.Fprint(e.Conn, "HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n")
			}
		}
		tc.Close()
		return
	}
	tc.SetDeadline(time.Time{})
	switch tc.ConnectionState().NegotiatedProtocol {
	case "", "http/1.1":
		l.deliver(&framedTLS{newFramingConn(tc), tc}, nil)
	default:
		l.deliver(tc, nil)
	}
}

func (l *listener) run() {
	go l.acceptLoop()
	if err := l.server.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
		log.Printf("proxy port %d stopped: %v", l.port, err)
	}
}

// Free the port immediately, then drain in-flight requests without blocking
// the next reload. Shutdown also waits for previously retired servers.
func (m *Manager) retire(l *listener) {
	l.Close()
	m.draining[l.server] = struct{}{}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := l.server.Shutdown(ctx); err != nil {
			l.server.Close()
		}
		m.mu.Lock()
		delete(m.draining, l.server)
		m.mu.Unlock()
	}()
}

func (m *Manager) Shutdown(ctx context.Context) error {
	m.mu.Lock()
	m.closed = true
	m.syncProbes(nil)
	if a := m.acme.Load(); a != nil {
		a.retired.Store(true)
	}
	servers := make([]*http.Server, 0, len(m.listeners)+len(m.draining))
	for _, l := range m.listeners {
		l.Close()
		servers = append(servers, l.server)
	}
	for s := range m.draining {
		servers = append(servers, s)
	}
	m.listeners = nil
	m.routes.Store(&routingTable{})
	m.commitH3(nil, nil)
	if m.rpcTransport != nil {
		defer m.rpcTransport.CloseIdleConnections()
	}
	m.mu.Unlock()
	m.probes.Wait()
	defer m.transport.CloseIdleConnections()
	if m.echo != nil {
		defer m.echo.transport.CloseIdleConnections()
	}
	var result error
	for _, s := range servers {
		if err := s.Shutdown(ctx); err != nil {
			s.Close()
			result = errors.Join(result, err)
		}
	}
	return result
}
