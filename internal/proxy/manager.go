// Package proxy hosts the WAF's HTTP and HTTPS data-plane listeners.
package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme"
	"mogate/internal/engine"
	"mogate/internal/engine/botmonitor"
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
	selfTests    sync.Map // single-use local probe tokens, removed when each request returns
	bindHost     string
	connections  connLimiter
	access       accessLog
	pipeline     *engine.Pipeline
	rooms        *waitingroom.Manager
	botTracker   botmonitor.Tracker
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
	listeners    map[endpoint]*listener
	streams      map[streamKey]*streamSocket
	http3        map[endpoint]*h3Listener
	draining     map[*http.Server]struct{}
	closed       bool
}

// A per-process Via pseudonym detects circular upstream configurations,
// including chains across different site ports and DNS aliases.
var via = "1.1 " + model.NewID("mogate")

type routingTable map[endpoint]*vhosts

type vhosts struct {
	acmeHosts   map[string]bool
	byName      map[string]*route
	only        *route
	tlsEnabled  bool
	h3Enabled   bool
	inspectRPC  bool
	redirect497 bool
}

type route struct {
	botPolicy        *botmonitor.Policy
	realIP           *RealIPResolver
	clientCAs        *x509.CertPool
	originTLS        *tls.Config
	customTransports []*http.Transport
	authTransport    http.RoundTripper
	policy           *compiledPolicy
	maps             []compiledMap
	modules          []HTTPModule
	named            map[string]*pathTarget
	advanced         bool
	paths            []*pathTarget
	dataDir          string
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
		listeners: make(map[endpoint]*listener), draining: make(map[*http.Server]struct{}),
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

func (m *Manager) WaitingRoomChanges() <-chan struct{} { return m.rooms.Changes() }

// WaitingRoomSamples reads the installed policy and live rooms together.
// Include idle rooms explicitly so a missing sample never means zero.
func (m *Manager) WaitingRoomSamples(limit int) []model.WaitingRoomStats {
	m.mu.Lock()
	defer m.mu.Unlock()
	var samples []model.WaitingRoomStats
	for _, site := range m.sites {
		if len(samples) >= limit {
			break
		}
		if site.Enabled && site.WaitingRoom.Enabled && site.Mode != "bypass" {
			samples = append(samples, m.rooms.Stats(site))
		}
	}
	return samples
}

// SiteObservations reads an immutable generation. Do not hold the listener
// mutex over ACME cache reads or send upstream URLs and raw error messages.
func (m *Manager) SiteObservations(ctx context.Context) map[string]model.SiteObservation {
	m.mu.Lock()
	sites := m.sites
	m.mu.Unlock()
	out := map[string]model.SiteObservation{}
	budget := 4096
	for _, site := range sites {
		if len(out) >= 1024 || ctx.Err() != nil {
			break
		}
		if !site.Enabled || (!site.AutoTLS && !site.HealthCheck.Enabled) {
			continue
		}
		var obs model.SiteObservation
		if site.AutoTLS {
			cert := m.CertStatus(ctx, site)
			obs.Certificate = &model.CertificateObservation{Status: cert.Status, Issuer: cert.Issuer, ExpiresAt: cert.ExpiresAt}
		}
		if site.HealthCheck.Enabled && budget > 0 {
			appendPool := func(nodes []model.Upstream) {
				for _, node := range nodes {
					if len(obs.Probes) >= budget {
						return
					}
					obs.Probes = append(obs.Probes, model.ProbeObservation{Healthy: node.Healthy, LatencyMS: node.LatencyMS})
				}
			}
			appendPool(m.UpstreamStats(site))
			for _, route := range m.RouteStats(site) {
				appendPool(route.Upstreams)
			}
			budget -= len(obs.Probes)
		}
		out[site.ID] = obs
	}
	return out
}

func (m *Manager) ClearWaitingRoom(id string) { m.rooms.Clear(id) }

func (m *Manager) Ports() []int {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := *m.routes.Load()
	ports := make([]int, 0, len(t))
	for p := range t {
		ports = append(ports, p.port)
	}
	for k := range m.streams {
		ports = append(ports, k.port)
	}
	slices.Sort(ports)
	return slices.Compact(ports)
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
	if site.HasPanelHTTP() {
		plain, err := site.HTTPView()
		if err != nil {
			return err
		}
		if _, err = compile(plain, nil); err != nil {
			return fmt.Errorf("HTTP 80: %w", err)
		}
	}
	if site.Stream != nil {
		_, err := validateStreamSite(site)
		return err
	}
	_, err := compile(site, nil)
	return err
}

func compile(site model.Site, tr http.RoundTripper) (*route, error) {
	model.NormalizeSite(&site)
	if err := waitingroom.ValidateExclusions(site.WaitingRoom.ExcludeRoutes); err != nil {
		return nil, err
	}
	// Keep the default pool's headers and timeouts local to "/" as in
	// the imported config. Never propagate them to OAuth or static files.
	if site.Web != nil && site.Web.DefaultProxy != nil {
		if len(site.Upstreams) == 0 {
			return nil, errors.New("默认代理策略需要默认上游")
		}
		for _, r := range site.Routes {
			if r.Path == "/" && !r.Regex && !r.Exact && len(r.When) == 0 {
				return nil, errors.New("路径 / 已覆盖默认上游")
			}
		}
		site.Routes = append(site.Routes, model.PathRoute{Path: "/", Priority: true, Upstreams: site.Upstreams, Policy: site.Web.DefaultProxy})
		site.Upstreams, site.Upstream = nil, ""
	}
	if err := validateGateway(site); err != nil {
		return nil, err
	}
	if err := validateSitePolicies(site); err != nil {
		return nil, err
	}
	if err := coraza.ValidateOverride(site.CRSOverride); err != nil {
		return nil, err
	}
	if err := model.ValidateListenAddresses(site.ListenAddresses); err != nil {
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
	r := &route{site: site, authTransport: tr, botPolicy: botmonitor.Compile(site)}
	if site.Web != nil {
		if code := site.Web.RedirectCode; code != 0 && !model.ValidRedirect(code) {
			return nil, errors.New("HTTPS 跳转状态码必须使用 301、302、307 或 308")
		}
		if port := site.Web.RedirectPort; port != 0 && (!site.TLSEnabled || !site.ForceHTTPS || port < 1 || port > 65535 || port == site.ListenPort) {
			return nil, errors.New("HTTP 跳转端口需要启用 HTTPS 和强制跳转，并与 HTTPS 端口不同")
		}
		if site.Web.RealIP != nil {
			resolver, err := siteRealIPResolver(*site.Web.RealIP)
			if err != nil {
				return nil, err
			}
			r.realIP = resolver
		}
		if err := site.Web.AccessLog.Validate(); err != nil {
			return nil, err
		}
	}
	if err := r.prepareTLS(); err != nil {
		return nil, err
	}
	if err := r.compilePaths(); err != nil {
		return nil, err
	}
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
			// ReverseProxy has already cleaned the query. Keep this URL before
			// SetURL adds the selected node's own path and query parameters.
			if s, ok := p.In.Context().Value(requestKey{}).(*requestState); ok && s.policy.Proxy.RetryCount() > 0 && canRetry(p.Out) {
				s.retryURL = new(*p.Out.URL)
			}
			ip := clientIP(p.In)
			node := r.rewriteTarget(p, ip)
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
			if state, ok := resp.Request.Context().Value(requestKey{}).(*requestState); ok && site.Web != nil && site.Web.AccessLog != nil {
				state.originID = clip(resp.Header.Get("X-Request-Id"), 256)
			}
			if resp.StatusCode == http.StatusSwitchingProtocols {
				if state, ok := resp.Request.Context().Value(requestKey{}).(*requestState); ok {
					state.upgraded = true
				}
			}
			// An upstream 403 is not a WAF verdict, even during a self-test.
			for _, key := range []string{"X-MoGate-Engine", "X-MoGate-Rule-ID", "X-MoGate-Event-ID", "X-MoGate-DLP", "X-MoGate-Dynamic-Protect", "X-MoGate-Mode", "X-MoGate-Cache"} {
				resp.Header.Del(key)
			}
			applySecurityHeaders(resp, site)
			if site.TLSEnabled && site.HTTP3Enabled {
				resp.Header.Del("Alt-Svc")
			}
			if err := r.inspectResponse(resp); err != nil {
				return err
			}
			if resp.StatusCode >= 400 {
				if s, ok := resp.Request.Context().Value(requestKey{}).(*requestState); ok && !s.blocked {
					s.originResponse = true
					if target, _ := r.fixedError(s, resp.StatusCode); target != nil {
						// Do not copy an intercepted origin's cookies, trailers or
						// potentially streaming body into a local error response.
						_ = resp.Body.Close()
						resp.Body, resp.Trailer, resp.ContentLength = http.NoBody, nil, 0
						clear(resp.Header)
						applySecurityHeaders(resp, site)
					}
				}
			}
			return nil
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
		return strings.Contains(line, challenge.CookieName) || strings.Contains(line, "__mogate_site_auth_") || strings.Contains(line, "__mogate_affinity_")
	}) {
		return
	}
	h.Del("Cookie")
	for _, line := range lines {
		parts := strings.Split(line, ";")
		parts = slices.DeleteFunc(parts, func(part string) bool {
			name, _, _ := strings.Cut(part, "=")
			return strings.TrimSpace(name) == challenge.CookieName || strings.HasPrefix(strings.TrimSpace(name), "__mogate_site_auth_") || strings.HasPrefix(strings.TrimSpace(name), "__mogate_affinity_")
		})
		if len(parts) > 0 {
			h.Add("Cookie", strings.TrimSpace(strings.Join(parts, ";")))
		}
	}
}

func (t routingTable) add(r *route) error {
	for _, addr := range r.site.BindAddresses() {
		if err := t.addHost(r, endpoint{addr, r.site.ListenPort}, r.site.TLSEnabled); err != nil {
			return err
		}
		if r.site.Web != nil && r.site.Web.RedirectPort != 0 {
			if err := t.addHost(r, endpoint{addr, r.site.Web.RedirectPort}, false); err != nil {
				return err
			}
		}
	}
	return nil
}

func (t routingTable) addHost(r *route, key endpoint, tlsEnabled bool) error {
	port := key.port
	v := t[key]
	if v == nil {
		v = &vhosts{byName: make(map[string]*route), only: r, tlsEnabled: tlsEnabled}
		t[key] = v
	} else {
		if v.tlsEnabled != tlsEnabled {
			return fmt.Errorf("port %d cannot mix HTTP and HTTPS", port)
		}
		v.only = nil
	}
	if port != r.site.ListenPort {
		v.only = nil
	}
	if w := r.site.Web; tlsEnabled && w != nil && (w.Redirect497 || w.BaotaCompat) {
		v.redirect497 = true
	}
	v.h3Enabled = v.h3Enabled || tlsEnabled && r.site.HTTP3Enabled
	v.inspectRPC = v.inspectRPC || r.site.HTTP2Enabled()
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
	streams := make(map[streamKey]*streamRule)
	var rpcTransport *http.Transport
	views := sites
	for _, s := range sites {
		if s.Enabled && s.HasPanelHTTP() {
			plain, err := s.HTTPView()
			if err != nil {
				return fmt.Errorf("site %s: %w", s.ID, err)
			}
			if len(views) == len(sites) {
				views = slices.Clone(sites)
			}
			views = append(views, plain)
		}
	}
	for _, site := range views {
		if !site.Enabled {
			continue
		}
		if len(site.ImportReview) != 0 {
			return fmt.Errorf("site %s: 待核对的导入草稿不能启用", site.ID)
		}
		if site.Stream != nil {
			model.NormalizeSite(&site)
			r, err := validateStreamSite(site)
			if err != nil {
				return fmt.Errorf("site %s: %w", site.ID, err)
			}
			key := streamKey{r.cfg.Protocol, endpoint{site.BindAddresses()[0], site.ListenPort}}
			if streams[key] != nil {
				return fmt.Errorf("重复的四层监听 %s %s", key.protocol, key.endpoint)
			}
			streams[key] = r
			continue
		}
		r, err := compile(site, m.transport)
		if err != nil {
			return fmt.Errorf("site %s: %w", site.ID, err)
		}
		r.dlpStats = &m.dlpStats
		r.hideEngine = settings.HideEngineHeaders
		if r.site.HTTP2Enabled() {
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
		r.dataDir = dataDir
		hasEcho := false
		bind := func(pool **upstreamPool, old *upstreamPool) {
			if *pool == nil {
				return
			}
			if m.echo != nil && m.echo.bind(*pool) {
				(*pool).refresh()
				hasEcho = true
			}
			if old != nil {
				*pool = old
			}
			if r.site.HealthCheck.Enabled {
				probes[*pool] = true
			}
		}
		previous := m.routes.Load()
		bind(&r.pool, previous.poolFor(r.site))
		for _, t := range r.paths {
			if t.pool != nil {
				bind(&t.pool, previous.pathPoolFor(r.site, t.PathRoute))
			}
		}
		if hasEcho {
			r.proxy.Transport = echoTransport{m.echo, r.proxy.Transport}
		}
		r.configureTransports(m, rpcTransport, hasEcho)
		r.retainCaches(previous.priorRoute(r.site))
		if r.pool != nil && r.pool.probeTransport == nil {
			r.pool.probeTransport = r.policy.transport
		}
		for _, t := range r.paths {
			if t.pool != nil && t.pool.probeTransport == nil {
				t.pool.probeTransport = t.policy.transport
			}
		}
		if err := next.add(r); err != nil {
			return err
		}
	}
	a, err := prepareACME(m.acme.Load(), next, settings, dataDir)
	if err != nil {
		return err
	}
	if err := validateSocketSet(next, streams); err != nil {
		return err
	}
	pendingStreams, err := m.bindStreams(streams)
	if err != nil {
		return err
	}
	defer func() {
		for _, s := range pendingStreams {
			s.close()
		}
	}()
	newH3, err := m.bindH3(next)
	if err != nil {
		return err
	}
	newListeners := make(map[endpoint]*listener)
	defer func() {
		for _, h := range newH3 {
			h.conn.Close()
		}
		for _, l := range newListeners {
			l.Close()
		}
	}()
	timeout := time.Duration(settings.SlowHeaderTimeoutSec) * time.Second
	for key, v := range next {
		old := m.listeners[key]
		if old != nil && old.server.ReadHeaderTimeout == timeout && (old.server.Protocols != nil) == v.inspectRPC {
			continue
		}
		network, addr, err := m.socketAddress(key, "tcp")
		if err != nil {
			return err
		}
		ln, err := proxySocket(network, addr, old)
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
		newListeners[key] = &listener{
			Listener: ln, manager: m, key: key,
			ready: make(chan acceptResult), done: make(chan struct{}),
			server: &http.Server{
				Protocols:         protocols,
				Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { m.serve(key, w, r) }),
				ConnContext:       func(ctx context.Context, c net.Conn) context.Context { return pacedContext(fingerprintContext(ctx, c)) },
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
	m.access.retain(dataDir, m.sites)
	m.routes.Swap(&next).closeIdle()
	m.commitStreams(streams, pendingStreams)
	pendingStreams = nil
	m.commitH3(next, newH3)
	newH3 = nil
	m.syncProbes(probes)
	for key, l := range newListeners {
		if old := m.listeners[key]; old != nil {
			m.retire(old)
		}
		m.listeners[key] = l
		go l.run()
	}
	newListeners = nil
	for key, l := range m.listeners {
		if next[key] == nil {
			delete(m.listeners, key)
			m.retire(l)
		}
	}
	return nil
}

// Select TLS once per new connection. Requests on an existing connection
// still consult the latest routing table on every request.
type listener struct {
	net.Listener
	key       endpoint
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
		v := (*l.manager.routes.Load())[l.key]
		if v != nil && v.tlsEnabled {
			protos := []string{"http/1.1", acme.ALPNProto}
			if v.inspectRPC {
				protos = []string{"h2", "http/1.1", acme.ALPNProto}
			}
			tc := tls.Server(&helloConn{Conn: c, detectPlain: v.redirect497}, l.manager.tlsConfig(func() *vhosts { return v }, false, protos))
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
				if l.redirectPlain(e.Conn) {
					tc.Close()
					return
				}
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
		log.Printf("proxy listener %s stopped: %v", l.key, err)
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
	m.routes.Swap(&routingTable{}).closeIdle()
	m.commitH3(nil, nil)
	m.commitStreams(nil, nil)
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
	m.access.shutdown(ctx)
	return result
}
