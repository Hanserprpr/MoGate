package proxy

import (
	"context"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"mogate/internal/engine/authgate"
	"mogate/internal/engine/bodyinspect"
	"mogate/internal/engine/challenge"
	"mogate/internal/engine/geoip"
	"mogate/internal/engine/waitingroom"
	"mogate/internal/model"
	"mogate/internal/visitor"
)

type requestKey struct{}

// A sink implementing timingSink replaces the legacy per-request Record call.
type timingSink interface {
	RecordTiming(siteID string, blocked bool, t model.RequestTiming)
}

type requestState struct {
	eventID        atomic.Pointer[string]
	panelDeny      model.Verdict
	panel          bool
	proxyChain     string
	originResponse bool
	earlyStatus    bool
	fixedResponse  *pathTarget
	originID       string
	location       *pathTarget
	policy         *compiledPolicy
	vars           variables
	effective      *url.URL
	retryURL       *url.URL
	redirect       string
	code           int
	authHeaders    http.Header
	preflight      bool
	node           origin
	pool           *upstreamPool
	sticky         *http.Cookie
	cache          string
	roomPass       bool
	presence       bool
	prompt         bool
	upstream       string
	upstreamTime   time.Duration
	attempts       int
	ip             string
	request        *http.Request
	start          time.Time
	sink           Sink
	blocked        bool
	upgraded       bool
}

func (m *Manager) ClientIP(r *http.Request) string {
	return m.resolver.Load().Resolve(r)
}

func clientIP(r *http.Request) string {
	if state, ok := r.Context().Value(requestKey{}).(*requestState); ok {
		return state.ip
	}
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

// A sink that aggregates events may replace the ID. Publish before writing
// response headers so the block page links to a durable event.
func publishEvent(sink Sink, e *model.AttackEvent) {
	e.RepeatCount = 1
	if live, ok := sink.(interface{ PublishLive(*model.AttackEvent) }); ok {
		live.PublishLive(e)
	} else {
		sink.Publish(*e)
	}
}

func (m *Manager) serve(key endpoint, w http.ResponseWriter, r *http.Request) {
	port := key.port
	v := (*m.routes.Load())[key]
	if v == nil || v.tlsEnabled != (r.TLS != nil) {
		w.Header().Set("Connection", "close")
		http.Error(w, "Listener configuration changed", http.StatusMisdirectedRequest)
		return
	}
	if len(r.Host) > 512 {
		http.Error(w, "Invalid host", http.StatusBadRequest)
		return
	}
	for _, hop := range r.Header.Values("Via") {
		if strings.Contains(hop, via) {
			http.Error(w, "Proxy loop detected", http.StatusLoopDetected)
			return
		}
	}
	if r.TLS == nil && strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
		if a := m.acme.Load(); a != nil && a.open && len(a.domains) > 0 {
			// A challenge on a different interface or port must never
			// receive a token from another site's ACME configuration.
			if host := hostName(r.Host); a.domains[host] && !v.acmeHosts[host] {
				http.NotFound(w, r)
				return
			}
			a.handler.ServeHTTP(w, r)
			return
		}
	}
	target := v.match(r.Host)
	if target == nil {
		http.NotFound(w, r)
		return
	}
	site := target.site
	if site.CRSOverride.Enabled && site.CRSOverride.BodyLimitKiB > 1024 && (site.Engines.Coraza || site.Engines.Semantic) && r.Body != nil && r.Body != http.NoBody {
		var release func()
		r, release = bodyinspect.TrackReplay(r)
		defer release()
	}
	if site.HTTP3Enabled && r.TLS != nil {
		w.Header().Set("Alt-Svc", h3AltSvc(port))
	} else if r.ProtoMajor == 3 {
		http.Error(w, "HTTP/3 disabled", http.StatusMisdirectedRequest)
		return
	}
	start := time.Now()
	resolver := target.realIP
	if resolver == nil {
		resolver = m.resolver.Load()
	}
	ip := resolver.Resolve(r)
	selfTest, err := m.consumeSelfTest(site.ID, r, ip)
	if err != nil {
		http.Error(w, "Self-test target changed", http.StatusMisdirectedRequest)
		return
	}
	state := &requestState{ip: ip, request: r, start: start, sink: m.sink}
	if site.Web != nil && site.Web.BaotaCompat {
		state.panel = true
		state.proxyChain = resolver.forwardedChain(r, ip)
	}
	status := http.StatusOK
	writer := &statusWriter{ResponseWriter: w, status: &status, client: r.Context()}
	w = writer
	var timing model.RequestTiming
	finalStatus := func() int {
		if !writer.committed {
			// A successful upgrade writes directly to the hijacked connection.
			if state.upgraded {
				return http.StatusSwitchingProtocols
			}
			if r.Context().Err() == context.Canceled {
				return 499 // Client closed before a final response was sent.
			}
		}
		return status
	}
	if site.Web != nil && site.Web.AccessLog != nil {
		received := &countedBody{ReadCloser: r.Body}
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = received
		}
		defer func() {
			sent := writer.sent
			if r.Method == http.MethodHead {
				sent = 0
			}
			if state.location == nil || state.location.Policy == nil || !state.location.Policy.AccessLogOff {
				m.access.record(target, state, status, sent, received.n.Load())
			}
		}()
	}
	presenceRequest, admitted := false, false
	defer func() {
		if presenceRequest {
			return // Browser presence traffic is not application traffic.
		}
		status = finalStatus()
		timing.Total = time.Since(start)
		if sink, ok := m.sink.(timingSink); ok {
			timing.Status = status
			timing.Kind = requestKind(r, status, writer.Header())
			timing.Origin, timing.OriginMeasured = state.upstreamTime, state.attempts > 0
			if !selfTest {
				if bot := model.MatchAIBot(r.UserAgent()); bot != "" {
					timing.AI = model.AISample{Channel: bot, Verified: site.VibeGuard.Enabled && site.VibeGuard.VerifyBotIP && m.pipeline.VerifiedBot(r.UserAgent(), ip)}
				} else if admitted && !state.blocked && status == http.StatusOK && (r.Referer() != "" || r.URL.RawQuery != "") {
					timing.AI = aiLanding(r, writer.Header())
				}
			}
			sink.RecordTiming(site.ID, state.blocked, timing)
		} else {
			m.sink.Record(site.ID, state.blocked, timing.Total)
		}
		m.pipeline.RecordEndpoint(site, r.Method, r.URL.Path, status, state.blocked)
	}()
	if site.ListenPort != port && r.TLS == nil {
		redirectHTTPS(w, r, site.ListenPort, site.Web)
		return
	}
	if !target.acceptsClient(r) {
		http.Error(w, "Client certificate required", 403)
		return
	}
	if site.ForceHTTPS && r.TLS == nil && !strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
		redirectHTTPS(w, r, site.HTTPSPort, site.Web)
		return
	}
	if site.Mode == "maintenance" {
		if _, allowed := target.maintenanceAllow.Match(ip); !allowed {
			target.serveMaintenance(w, m.settings.Load().PageTheme)
			return
		}
		// Only this request may enter the regular protection pipeline.
		site.Mode = "protect"
	}
	if (site.AuthGate.Enabled || strings.HasPrefix(r.URL.Path, "/__mogate_auth/")) && authgate.Handle(w, r, site, ip, m.settings.Load().PageTheme) {
		return
	}
	switch r.URL.Path {
	case challenge.BrowserPath:
		challenge.ServeBrowser(w, r)
		return
	case challenge.PromptPath:
		challenge.ServePrompt(w, r, site, ip)
		return
	}
	if r.URL.Path == challenge.VerifyPath {
		challenge.Verify(w, r, site, ip)
		return
	}
	if r.URL.Path == challenge.CaptchaVerifyPath {
		challenge.VerifyCaptcha(w, r, site, ip)
		return
	}
	switch r.URL.Path {
	case waitingroom.PresenceScriptPath:
		presenceRequest = true
		waitingroom.ServePresenceScript(w, r, site)
		return
	case waitingroom.HeartbeatPath:
		presenceRequest = true
		if len(r.Header.Values(waitingroom.RecoveryHeader)) == 0 {
			m.rooms.Heartbeat(w, r, site, ip)
			return
		}
		// Only explicit recovery can allocate capacity. Run request
		// protection before admission, then terminate locally in forward.
	}
	if r.URL.Path == waitingroom.StatusPath && m.rooms.Handle(w, r, site, ip, m.settings.Load().PageTheme) {
		return
	}
	if err := target.plan(state); err != nil {
		http.Error(w, "Invalid request path or variables", 400)
		return
	}
	if target.panelRedirectFirst(state) {
		out := &contentWriter{ResponseWriter: w, route: target, state: state}
		defer out.close()
		http.Redirect(out, r, state.redirect, state.code)
		return
	}
	if state.effective.Path != r.URL.Path {
		if strings.HasPrefix(state.effective.Path, "/__mogate_") {
			http.NotFound(w, r)
			return
		}
		if site.AuthGate.Enabled {
			view := r.WithContext(r.Context())
			view.URL = state.effective
			if authgate.Handle(w, view, site, ip, m.settings.Load().PageTheme) {
				return
			}
		}
	}
	if opts := state.policy.Proxy; opts.ClientTimeoutSec > 0 {
		_ = http.NewResponseController(w).SetReadDeadline(start.Add(time.Duration(opts.ClientTimeoutSec) * time.Second))
	}
	var verdict model.Verdict
	if site.Mode != "bypass" {
		// Time the actual request-side checks, including any body reads they
		// require. Keep routing, queueing, origin and response work separate.
		inspectStart := time.Now()
		timing.WAFMeasured = true
		if site.Hotlink.Enabled && !allowReferer(site, r) {
			verdict = model.Verdict{Engine: "hotlink", AttackType: "Hotlink", Action: "block", StatusCode: http.StatusForbidden, RuleID: "hotlink-referer", RuleMsg: "禁止外部站点盗链"}
		}
		if site.UploadGuard.Enabled && verdict.Action == "" {
			var cleanup func()
			verdict, cleanup = inspectUpload(site.UploadGuard, r)
			if cleanup != nil {
				defer cleanup()
			}
		}
		if verdict.Action == "" {
			verdict = m.pipeline.Inspect(site, r, ip)
			// Capacity pressure is not a client violation. Do not emit an attack
			// event or feed the adaptive ban list for this transient condition.
			if verdict.Engine == "coraza" && verdict.RuleID == "inspection-capacity" {
				timing.WAF = time.Since(inspectStart)
				http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
				return
			}
		}
		if site.WSGRPCInspect && (verdict.Action == "" || verdict.Action == "observe") {
			if v := m.inspectProtocols(site, r, ip); v.Action != "" {
				verdict = v
			}
		}
		if verdict.Action != "block" && verdict.Action != "challenge" {
			rule := ""
			if site.BotChallenge.SiteWide() {
				rule = "-always"
			} else if waitingroom.RequiresChallenge(site) && (presenceRequest || waitingroom.ProtectedRequest(r, site)) {
				rule = "-waiting-room"
			}
			if rule != "" && !challenge.Passed(r, site, ip) {
				verdict = model.Verdict{Engine: "challenge", AttackType: "Bot", Action: "challenge", RuleID: site.BotChallenge.Mode + rule, RuleMsg: "浏览器人机验证", StatusCode: http.StatusTooManyRequests}
			}
		}
		timing.WAF = time.Since(inspectStart)
	}
	if state.panelDeny.Action != "" && site.Mode != "bypass" && (verdict.Action == "" || verdict.Action == "allow" || verdict.Action == "observe") {
		verdict = state.panelDeny
	}
	// Terminate local exercises here, including bypass, allow and observe.
	// A disabled rule must never turn an exercise into a probe of the origin.
	forward := func(w http.ResponseWriter) {
		if selfTest {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if presenceRequest {
			m.rooms.Recover(w, r, site, ip)
			return
		}
		if !m.rooms.Handle(w, r, site, ip, m.settings.Load().PageTheme) {
			admitted = true
			// Observe only admitted reads. This independent event never enters
			// the verdict, smart-ban, challenge or request snapshot paths.
			if target.botPolicy != nil {
				sample := m.botTracker.Begin(target.botPolicy, r, ip)
				defer sample.End()
				if e := sample.Event; e != nil {
					defer func() {
						e.SiteID, e.SiteName = site.ID, site.Name
						e.StatusCode = finalStatus()
						e.LatencyMS = float64(time.Since(start)) / float64(time.Millisecond)
						publishEvent(m.sink, e)
					}()
				}
			}
			// Decide on the public URL, before any internal rewrite. Neither
			// the queue page nor a bypassed route reaches this hook as admitted.
			state.prompt = waitingroom.DocumentNavigation(r) && presenceNavigation(r) && m.pipeline.MayChallenge(site)
			if waitingroom.ProtectedRequest(r, site) {
				state.roomPass, writer.roomPass = true, true
				state.presence = waitingroom.ProtectedDocument(r, site) && presenceNavigation(r)
				state.prompt = state.prompt || (state.presence && waitingroom.RequiresChallenge(site))
			}
			if site.Mode != "bypass" {
				stripDisallowedUpgrade(r.Header)
			}
			if site.WSGRPCInspect && site.Mode != "bypass" && strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				ws := m.wrapWebSocket(w, r, site, state)
				w = ws
				defer func() {
					if ws.blocked.Load() {
						state.blocked = true
					}
				}()
			}
			// Response-side DLP adds its own engine and rule headers.
			writer.hideEngine = m.settings.Load().HideEngineHeaders
			if cleanup, code := prepareBody(r, state); cleanup != nil || code != 0 {
				if cleanup != nil {
					defer cleanup()
				}
				if code != 0 {
					http.Error(w, http.StatusText(code), code)
					return
				}
			}
			if target.advanced || site.LBStrategy == "sticky" {
				out := &contentWriter{ResponseWriter: w, route: target, state: state}
				defer out.close()
				w = out
			}
			defer state.releaseNode()
			target.forward(w, r.WithContext(context.WithValue(r.Context(), requestKey{}, state)), state)
		}
	}
	if verdict.Action == "" || verdict.Action == "allow" {
		forward(w)
		return
	}
	state.blocked = site.Mode == "protect" && verdict.Action != "observe"
	event := model.AttackEvent{SelfTest: selfTest,
		ID: model.NewID("evt"), Timestamp: start.UTC(), SiteID: site.ID, SiteName: site.Name,
		ClientIP: ip, Method: strings.Clone(clip(r.Method, 64)), Host: r.Host,
		Engine: verdict.Engine, MLScore: verdict.Score, AttackType: verdict.AttackType, RuleID: verdict.RuleID,
		RuleMsg: verdict.RuleMsg, MatchedPayload: clip(verdict.MatchedPayload, 1024),
	}
	publish := func() {
		event.LatencyMS = float64(time.Since(start)) / float64(time.Millisecond)
		event.Country, _ = geoip.Lookup(ip)
		attachFingerprint(r, &event)
		publishEvent(m.sink, &event)
		state.eventID.Store(&event.ID)
	}
	if state.blocked {
		// A slow client must not hold the block response indefinitely.
		if r.Body != nil && r.Body != http.NoBody {
			http.NewResponseController(w).SetReadDeadline(time.Now().Add(2 * time.Second))
		}
		event.Action = "blocked"
		event.StatusCode = verdict.StatusCode
		if event.StatusCode < 400 || event.StatusCode > 599 {
			event.StatusCode = http.StatusForbidden
		}
		if event.StatusCode == http.StatusRequestEntityTooLarge {
			// Do not solicit the body via 100-continue after rejecting its size.
			headersOnly := *r
			headersOnly.Body = nil
			snapshot(&headersOnly, &event, false)
		} else {
			snapshot(r, &event, false)
		}
		if verdict.Action == "challenge" {
			event.Action = "challenged"
			event.StatusCode = http.StatusTooManyRequests
			publish()
			blockHeaders(w, *m.settings.Load(), event)
			if r.Header.Get("Sec-Fetch-Dest") != "document" {
				writer.promptTicket = challenge.Ticket(site, ip, r.Method)
			}
			if site.BotChallenge.Mode == "captcha" {
				challenge.RenderCaptcha(w, r, site, ip, event.ID, m.settings.Load().PageTheme)
			} else {
				challenge.RenderPoW(w, r, site, ip, event.ID, m.settings.Load().PageTheme)
			}
		} else {
			publish()
			renderBlock(w, *m.settings.Load(), event)
		}
	} else {
		// Preserve observations even when ReverseProxy aborts the stream.
		defer func() {
			event.StatusCode = finalStatus()
			publish()
		}()
		event.Action = "observed"
		if err := snapshot(r, &event, true); err != nil {
			http.Error(w, "Invalid request body", http.StatusBadRequest)
		} else {
			forward(w)
		}
	}
}

// Use protocol evidence and known polling routes, never request duration.
func requestKind(r *http.Request, status int, headers http.Header) string {
	if status == http.StatusSwitchingProtocols && strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return "websocket"
	}
	if media, _, _ := strings.Cut(headers.Get("Content-Type"), ";"); strings.EqualFold(strings.TrimSpace(media), "text/event-stream") {
		return "sse"
	}
	if r.Method == http.MethodGet || r.Method == http.MethodPost {
		// Discourse can be mounted under a subdirectory. Keep the original
		// path for cancelled polls where the backend sent no headers.
		if _, tail, found := strings.Cut(r.URL.Path, "/message-bus/"); found {
			if id, action, _ := strings.Cut(tail, "/"); id != "" && action == "poll" {
				return "long_poll"
			}
		}
	}
	return ""
}

// Unwrap lets ReverseProxy retain ResponseController streaming and upgrade
// support while logging the actual upstream status for observed requests.
type statusWriter struct {
	promptTicket string
	http.ResponseWriter
	status     *int
	client     context.Context
	committed  bool
	roomPass   bool
	hideEngine bool
	sent       int64
}

func (s *statusWriter) Write(p []byte) (int, error) {
	if !s.committed && s.client.Err() == context.Canceled {
		return 0, context.Canceled
	}
	if !s.committed && s.roomPass {
		privateRoomHeaders(s.Header())
	}
	s.committed = true // net/http implicitly commits 200 on the first Write.
	n, err := s.ResponseWriter.Write(p)
	s.sent += int64(n)
	return n, err
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }
func (s *statusWriter) FlushError() error {
	if !s.committed {
		if s.client.Err() == context.Canceled {
			return context.Canceled
		}
		// A successful flush can commit an implicit 200 before any body.
		if s.roomPass {
			privateRoomHeaders(s.Header())
		}
		if err := http.NewResponseController(s.ResponseWriter).Flush(); err != nil {
			return err
		}
		s.committed = true
		return nil
	}
	return http.NewResponseController(s.ResponseWriter).Flush()
}

func (s *statusWriter) WriteHeader(code int) {
	// The client can also disappear during body inspection, authorization,
	// or initial buffering, before the reverse proxy takes over.
	if s.committed || s.client.Err() == context.Canceled {
		return
	}
	if code >= 200 || code == http.StatusSwitchingProtocols {
		*s.status = code
		s.committed = true
		if s.roomPass {
			privateRoomHeaders(s.Header())
		}
	}
	// Never allow an origin 429 (or custom response header) to replay a write.
	s.Header().Del(challenge.TicketHeader)
	if code == http.StatusTooManyRequests && s.promptTicket != "" {
		s.Header().Set(challenge.TicketHeader, s.promptTicket)
	}
	if s.hideEngine {
		hideEngineHeaders(s.Header())
	}
	s.ResponseWriter.WriteHeader(code)
}

func hideEngineHeaders(h http.Header) {
	h.Del("X-MoGate-Engine")
	h.Del("X-MoGate-Rule-ID")
}

var blockPage = visitor.New("block", "")

func blockHeaders(w http.ResponseWriter, s model.Settings, e model.AttackEvent) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; sandbox")
	h.Set("X-MoGate-Event-ID", e.ID)
	if s.HideEngineHeaders && !e.SelfTest {
		hideEngineHeaders(h)
		return
	}
	h.Set("X-MoGate-Engine", e.Engine)
	h.Set("X-MoGate-Rule-ID", e.RuleID)
}
func renderBlock(w http.ResponseWriter, s model.Settings, e model.AttackEvent) {
	blockHeaders(w, s, e)
	w.WriteHeader(e.StatusCode)
	if s.BlockPageTitle == "" {
		s.BlockPageTitle = "访问已被 墨关 MoGate 拦截"
	}
	if s.BlockPageSubtitle == "" {
		s.BlockPageSubtitle = "如有疑问，请向站点管理员提供下方请求编号。"
	}
	page := s.BlockPageHTML
	if page == "" {
		site := e.Host
		if site == "" {
			site = e.SiteName
		}
		blockPage.Execute(w, struct {
			visitor.Page
			EventID string
		}{visitor.Page{Theme: s.PageTheme, Site: site, Badge: fmt.Sprintf("HTTP %d · ACCESS DENIED", e.StatusCode), Title: s.BlockPageTitle, Subtitle: s.BlockPageSubtitle}, e.ID})
		return
	}
	page = strings.NewReplacer(
		"{{title}}", html.EscapeString(s.BlockPageTitle),
		"{{subtitle}}", html.EscapeString(s.BlockPageSubtitle),
		"{{request_id}}", e.ID, "{{event_id}}", e.ID, "{{.RequestID}}", e.ID, "{{.EventID}}", e.ID,
	).Replace(page)
	io.WriteString(w, page)
	if !strings.Contains(page, e.ID) {
		io.WriteString(w, "<p>Request ID: <code>"+e.ID+"</code></p>")
	}
}
