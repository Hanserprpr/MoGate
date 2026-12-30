// Package api exposes the authenticated MoGate control plane.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mogate/internal/cluster"
	"mogate/internal/engine"
	"mogate/internal/engine/geoip"
	"mogate/internal/hub"
	"mogate/internal/model"
	"mogate/internal/proxy"
	"mogate/internal/storage"
)

// Telemetry links both outputs to the data plane without synchronous database I/O.
type Telemetry struct {
	Store    *storage.Store
	Hub      *hub.Hub
	OnEvent  func(model.AttackEvent)
	dropped  atomic.Uint64
	feedback func(model.AttackEvent)
	alerts   attackAlerts
}

func (t *Telemetry) Record(id string, blocked bool, d time.Duration) {
	t.Hub.Record(blocked, d)
	t.Store.Record(id, blocked, d)
}
func (t *Telemetry) RecordTiming(id string, blocked bool, sample model.RequestTiming) {
	t.Hub.Record(blocked, sample.Total)
	t.Store.RecordTiming(id, blocked, sample)
}

func (t *Telemetry) Dropped() uint64 { return t.dropped.Load() }

func (t *Telemetry) Publish(e model.AttackEvent) { t.publish(&e, false) }

func (t *Telemetry) PublishLive(e *model.AttackEvent) { t.publish(e, false) }

// A webhook can retry a rejected event. Avoid duplicate broadcasts and
// feedback on retry. Proxy and file events have no such recovery channel.
func (t *Telemetry) publish(e *model.AttackEvent, retryable bool) bool {
	if e.Country == "" {
		e.Country, _ = geoip.Lookup(e.ClientIP)
	}
	if !t.Store.EnqueueLive(e) {
		if retryable {
			return false
		}
		t.dropped.Add(1)
	}
	t.Hub.Publish(*e)
	t.alerts.publish(*e)
	if t.OnEvent != nil && !e.SelfTest && e.NodeID == "" {
		t.OnEvent(*e)
	}
	if t.feedback != nil {
		t.feedback(*e)
	}
	return true
}

type Server struct {
	hubCertPin     atomic.Pointer[string]
	fleetManaged   atomic.Pointer[model.FleetAgentConfig]
	fleetBans      fleetBanRegistry
	fleetStreams   fleetStreamRegistry
	runtimeReports runtimeRegistry
	roomReports    roomReportRegistry
	observations   sync.Map // authenticated node ID -> observationSample
	roomClears     roomClearRegistry
	fleetApplied   atomic.Int64
	cluster        atomic.Pointer[cluster.Adapter]
	feedSync       atomic.Bool
	certCheck      chan struct{}
	patchClient    *http.Client
	*Telemetry
	pipeline *engine.Pipeline
	proxy    *proxy.Manager
	secret   []byte
	mux      *http.ServeMux
	// Serialize configuration changes from validation through publication.
	write       sync.Mutex
	access      atomic.Pointer[adminAccess]
	loginLimits [16]loginShard

	sessionMu              sync.Mutex
	streamTickets          map[string]streamGrant
	revokedSessions        map[string]time.Time
	revocationsOnDiskUntil time.Time
	userCutoffs            map[string]int64
	nextSessionGC          time.Time
}

func New(t *Telemetry, p *engine.Pipeline, m *proxy.Manager, secret string) (*Server, error) {
	if secret == "" {
		var err error
		secret, err = t.Store.JWTSecret()
		if err != nil {
			return nil, err
		}
	}
	revoked, err := t.Store.LoadRevokedSessions(time.Now().UTC())
	if err != nil {
		return nil, err
	}
	s := &Server{
		Telemetry: t, pipeline: p, proxy: m, secret: []byte(secret), mux: http.NewServeMux(),
		patchClient: newPatchClient(), certCheck: make(chan struct{}, 1),
		streamTickets:   make(map[string]streamGrant),
		revokedSessions: revoked,
		userCutoffs:     make(map[string]int64),
	}
	// Logout still records IDs when the memory table is full. Keep the same
	// bound after restart and consult SQLite until overflow entries expire.
	if len(revoked) > maxRevokedSessions {
		for id, exp := range revoked {
			if exp.After(s.revocationsOnDiskUntil) {
				s.revocationsOnDiskUntil = exp
			}
			delete(revoked, id)
			if len(revoked) == maxRevokedSessions {
				break
			}
		}
	}
	t.feedback = p.Feedback
	if err := p.Smart.Open(t.Store); err != nil {
		return nil, err
	}
	p.SetOnDynamicBan(s.onDynamicBan)
	p.OnCrowdSecChange(func() { s.fleetStreams.wake("") })
	p.Start(context.Background(), t.Publish)
	if err := s.loadFeeds(); err != nil {
		return nil, err
	}
	if err := s.Reload(); err != nil {
		return nil, err
	}
	s.routes()
	go s.watchCertificates()
	go s.watchFeeds()
	go s.watchDigest()
	return s, nil
}

// Reload re-reads stored settings, listeners and engine policies on SIGHUP.
// Prepare the policy and bind all new ports before publishing any changes.
func (s *Server) Reload() error {
	s.write.Lock()
	defer s.write.Unlock()
	policy, err := s.loadPolicy()
	if err != nil {
		return err
	}
	commit, err := s.pipeline.Prepare(policy)
	if err != nil {
		return err
	}
	settings, err := s.Store.Settings()
	if err != nil {
		return err
	}
	sites := localSites(policy.Sites)
	if err := validateSettings(settings); err != nil {
		return err
	}
	acl, err := s.adminPolicy(settings, nil)
	if err != nil {
		return err
	}
	err = s.proxy.ReloadConfig(sites, settings, s.Store.DataDir(), func() error {
		s.configureServices(settings)
		s.Store.SetAggregateWindow(settings.EventAggregateWindowSec)
		s.access.Store(acl)
		commit()
		return nil
	})
	if err == nil {
		s.scheduleCertCheck()
	}
	return err
}

type endpoint func(*http.Request) (any, error)
type clientError struct {
	status  int
	message string
}

func (e *clientError) Error() string { return e.message }
func bad(msg string) error           { return &clientError{400, msg} }

var unauthorized = &clientError{401, "invalid credentials or expired token"}

func respond(w http.ResponseWriter, data any, err error) {
	status, code, message := 200, 0, "ok"
	if err != nil {
		var e *clientError
		switch {
		case errors.As(err, &e):
			status, message = e.status, e.message
		case errors.Is(err, storage.ErrNotFound):
			status, message = 404, "not found"
		default:
			status, message = 500, "internal server error"
			log.Printf("control plane: %v", err)
		}
		data = nil
		code = status
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    any    `json:"data"`
	}{code, message, data})
}

func decode(r *http.Request, v any) error {
	// ServeHTTP limits the body before any control plane handler is called.
	body, err := io.ReadAll(r.Body)
	body = bytes.TrimSpace(body)
	if err != nil || len(body) == 0 || body[0] != '{' || json.Unmarshal(body, v) != nil {
		return bad("expected one JSON object")
	}
	return nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	limit := int64(1 << 20)
	if r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/api/v1/sites/") && (strings.HasSuffix(r.URL.Path, "/encrypt-preview") || strings.HasSuffix(r.URL.Path, "/dlp-preview")) {
		// Allow a 2 MiB sample and JSON encoding overhead. The transformer
		// enforces the decoded payload limit independently.
		limit = 3 << 20
	}
	if r.Method == "POST" && r.URL.Path == "/api/v1/system/backup/import" {
		limit = 32 << 20
	}
	if r.Method == "POST" && r.URL.Path == "/api/v1/fleet/import-nginx" {
		limit = model.FleetImportMaxBytes
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if r.URL.Path == "/internal/echo" {
		echo(w, r)
		return
	}
	if acl := s.access.Load(); acl != nil && r.URL.Path != "/api/v1/health" && len(acl.allow) > 0 && !acl.permits(acl.resolver.Resolve(r)) {
		respond(w, nil, &clientError{403, "client IP not allowed"})
		return
	}
	if r.URL.Path == "/metrics" {
		s.metrics(w, r)
		return
	}
	if s.serveFleetNode(w, r) {
		return
	}
	if !(r.Method == "POST" && r.URL.Path == "/api/v1/auth/login" || r.Method == "GET" && r.URL.Path == "/api/v1/health") {
		auth, err := s.authenticate(r)
		if err != nil {
			respond(w, nil, err)
			return
		}
		if auth.user.MustChangePassword && !(r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/logout" ||
			r.Method == http.MethodGet && r.URL.Path == "/api/v1/auth/me" ||
			r.Method == http.MethodPut && r.URL.Path == "/api/v1/auth/password") {
			respond(w, nil, &clientError{http.StatusForbidden, "首次登录必须先修改初始密码"})
			return
		}
		r = withAuth(r, auth)
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	route := func(pattern string, fn endpoint) {
		method, path, _ := strings.Cut(pattern, " ")
		notify := path != "/events/stream/ticket" && changesPolicy(method, path)
		if notify || method != "GET" && strings.HasPrefix(path, "/fleet/") {
			fn = s.hubOnly(fn)
		}
		fn = s.audited(pattern, protected(method, path, fn))
		s.mux.HandleFunc(method+" /api/v1"+path, func(w http.ResponseWriter, r *http.Request) {
			data, err := fn(r)
			// Site batches persist their revision in the same transaction.
			batch, batched := data.(siteBatchResult)
			if notify && err == nil && (!batched || batch.Updated > 0) {
				if !batched {
					if _, bumpErr := s.Store.BumpPolicyRevision(); bumpErr != nil {
						log.Printf("fleet: policy committed but revision update failed: %v", bumpErr)
					}
				}
				s.cluster.Load().Notify()
				s.fleetStreams.wake("")
			}
			respond(w, data, err)
		})
	}
	route("GET /health", func(*http.Request) (any, error) { return map[string]string{"status": "ok"}, nil })
	route("POST /auth/login", s.login)
	route("POST /auth/logout", s.logout)
	route("GET /auth/2fa/status", func(r *http.Request) (any, error) { return map[string]bool{"enabled": currentUser(r).TOTPEnabled}, nil })
	route("POST /auth/2fa/setup", s.setupTOTP)
	route("POST /auth/2fa/enable", s.enableTOTP)
	route("POST /auth/2fa/disable", s.disableTOTP)
	route("GET /auth/me", func(r *http.Request) (any, error) { return currentUser(r), nil })
	route("PUT /auth/password", s.password)
	route("GET /dashboard/overview", s.overview)
	route("GET /dashboard/ai-traffic", s.aiTraffic)
	route("GET /fleet/nodes", s.fleetNodes)
	route("GET /fleet/tokens", s.fleetTokens)
	route("POST /fleet/tokens", s.createFleetToken)
	route("DELETE /fleet/tokens/{id}", s.deleteFleetToken)
	route("PUT /fleet/nodes/{id}", s.updateFleetNode)
	route("POST /fleet/nodes/{id}/sync", s.syncFleetNode)
	route("DELETE /fleet/nodes/{id}", s.deleteFleetNode)
	route("GET /emergency/status", s.emergencyStatus)
	route("POST /emergency/enable", s.enableEmergency)
	route("POST /emergency/disable", s.disableEmergency)
	route("POST /events/stream/ticket", s.streamTicket)
	s.mux.HandleFunc("GET /api/v1/events/stream", func(w http.ResponseWriter, r *http.Request) {
		auth := currentAuth(r)
		ctx, cancel := context.WithDeadline(r.Context(), auth.expiresAt)
		defer cancel()
		r = hub.WithStreamCheck(r.WithContext(ctx), func() bool { return s.sessionValid(auth.session) })
		s.Hub.ServeStream(w, r, currentUser(r).Username, currentSessionID(r))
	})
	route("GET /events", s.events)
	route("GET /events/{id}", s.event)
	route("POST /events/{id}/ban-ip", s.ban)
	route("POST /events/{id}/whitelist", s.whitelist)
	route("GET /system/audit", s.audit)
	route("GET /system/backup/export", s.exportBackup)
	route("POST /system/backup/export", s.exportBackup)
	route("POST /system/backup/import", s.importBackup)
	route("GET /geo/lookup", s.geoLookup)
	route("GET /rules/geo", s.geoRule)
	route("PUT /rules/geo", s.geoRule)
	route("POST /sites/{id}/dlp-preview", s.dlpPreview)
	route("GET /system/dlp/stats", s.dlpStats)
	route("GET /sites", s.listSites)
	route("POST /sites/batch", s.changeSiteBatch)
	s.registerNginxPreview()
	route("POST /sites/import/nginx/apply", s.applyNginxImport)
	route("GET /sites/{id}/cert/status", s.certStatus)
	route("GET /sites/modules", func(*http.Request) (any, error) { return items(proxy.HTTPModules(), nil) })
	route("GET /sites/{id}/runtime", s.siteRuntime)
	route("POST /sites/{id}/cache/clear", s.siteRuntime)
	route("GET /sites/{id}/access-logs", s.accessLogs)
	route("GET /waiting-room/stats", s.liveRoomStats)
	route("GET /sites/{id}/waiting-room/stats", s.roomStats)
	route("POST /sites/{id}/waiting-room/clear", s.clearRoom)
	route("POST /sites/{id}/encrypt-preview", s.encryptPreview)
	for _, pattern := range []string{"POST /sites", "PUT /sites/{id}", "PATCH /sites/{id}/mode", "DELETE /sites/{id}"} {
		route(pattern, s.changeSite)
	}
	route("GET /rules/presets", s.presets)
	route("PUT /rules/presets", s.presets)
	route("PUT /rules/presets/{id}", s.presets)
	route("GET /rules/patches", s.patches)
	route("POST /rules/patches", s.changePatch)
	route("PUT /rules/patches/{id}", s.changePatch)
	route("DELETE /rules/patches/{id}", s.changePatch)
	route("POST /rules/patches/{id}/sync", s.changePatch)
	route("GET /api-shield/endpoints", s.endpoints)
	route("GET /api-shield/schemas/{id}", s.schema)
	route("PUT /api-shield/schemas/{id}", s.schema)
	route("GET /rules/smart-bans", s.smartBans)
	route("POST /rules/smart-bans/release", s.releaseSmartBan)
	route("POST /rules/smart-bans/confirm", s.confirmSmartBan)
	route("GET /rules/ip", s.ipRules)
	route("POST /rules/ip", s.createIP)
	route("DELETE /rules/ip/{id}", s.deleteFleetIP)
	route("GET /rules/coraza/groups", s.groups)
	route("PUT /rules/coraza/groups/{id}", s.changeGroup)
	route("PUT /rules/coraza/settings", s.engineConfig("coraza"))
	route("GET /rules/custom", func(*http.Request) (any, error) { return items(s.Store.CustomRules()) })
	route("GET /rules/cc", func(*http.Request) (any, error) { return items(s.ccRules()) })
	for _, method := range []string{"POST", "PUT", "DELETE"} {
		suffix := "/{id}"
		if method == "POST" {
			suffix = ""
		}
		route(method+" /rules/custom"+suffix, s.changeCustom)
		route(method+" /rules/cc"+suffix, s.changeCC)
	}
	route("GET /engines", s.engines)
	route("PUT /engines/semantic", s.engineConfig("semantic"))
	route("PUT /engines/crowdsec", s.engineConfig("crowdsec"))
	route("GET /engines/crowdsec/decisions", s.decisions)
	route("DELETE /engines/crowdsec/decisions/{id}", func(r *http.Request) (any, error) {
		if id := r.URL.Query().Get("node_id"); id != "" && id != "local" {
			return nil, bad("远程节点决策仅供查看")
		}
		deleted, err := s.pipeline.DeleteDecision(r.Context(), r.PathValue("id"))
		if err != nil {
			return nil, &clientError{http.StatusBadGateway, "CrowdSec LAPI deletion failed"}
		}
		if !deleted {
			return nil, storage.ErrNotFound
		}
		return struct{}{}, nil
	})
	route("PUT /engines/openappsec", s.engineConfig("openappsec"))
	route("POST /engines/openappsec/ingest", s.ingest)
	route("POST /engines/test", s.selfTest)
	route("GET /system/health", func(*http.Request) (any, error) { return s.Hub.Health(s.Store.SizeMB()), nil })
	route("GET /system/settings", s.getSettings)
	route("GET /system/cluster/status", s.clusterStatus)
	route("POST /system/settings/test-digest", s.testDigest)
	for _, pattern := range []string{"GET /system/users", "POST /system/users", "PUT /system/users/{username}", "DELETE /system/users/{username}"} {
		route(pattern, s.users)
	}
	for _, pattern := range []string{"GET /rules/feeds", "POST /rules/feeds", "PUT /rules/feeds/{id}", "DELETE /rules/feeds/{id}", "POST /rules/feeds/{id}/sync"} {
		route(pattern, s.feeds)
	}
	route("PUT /system/settings", s.settings)
	route("POST /system/settings/test-alert", s.testAlert)
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { respond(w, nil, storage.ErrNotFound) })
}

func items[T any](xs []T, err error) (any, error) {
	if xs == nil {
		xs = []T{}
	}
	return map[string]any{"items": xs}, err
}

func echo(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if origin := r.Header.Get("X-MoGate-Original-Path"); origin != "" {
		if original, err := url.PathUnescape(origin); err == nil {
			path = original
		}
	}
	headers := r.Header.Clone()
	headers.Del("X-MoGate-Original-Path")
	headers.Set("Host", r.Host)
	for _, key := range []string{"Authorization", "Proxy-Authorization", "Cookie", "X-Api-Key"} {
		if headers.Get(key) != "" {
			headers.Set(key, "[REDACTED]")
		}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	json.NewEncoder(w).Encode(map[string]any{"method": r.Method, "path": path, "headers": headers, "query": r.URL.Query()})
}

func dashboardSpan(r *http.Request) time.Duration {
	return map[string]time.Duration{"": 24 * time.Hour, "1h": time.Hour, "6h": 6 * time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour}[r.URL.Query().Get("range")]
}

func (s *Server) aiTraffic(r *http.Request) (any, error) {
	span := dashboardSpan(r)
	if span == 0 {
		return nil, bad("invalid range")
	}
	if err := s.Store.Flush(); err != nil {
		return nil, err
	}
	q := r.URL.Query()
	return s.Store.AITraffic(r.Context(), span, q.Get("site_id"), q.Get("platform"))
}

func (s *Server) overview(r *http.Request) (any, error) {
	span := dashboardSpan(r)
	if span == 0 {
		return nil, bad("invalid range")
	}
	if err := s.Store.Flush(); err != nil {
		return nil, err
	}
	nodeID := r.URL.Query().Get("node_id")
	overview, err := s.Store.OverviewForNode(time.Now().Add(-span), nodeID)
	if err != nil {
		return nil, err
	}
	active, err := s.activeSmart(nodeID)
	if err != nil {
		return nil, err
	}
	overview.KPI.ActiveBans += int64(len(active))
	for i, ip := range overview.TopIPs {
		if !ip.Banned {
			overview.TopIPs[i].Banned = slices.ContainsFunc(active, func(b model.SmartBan) bool { return b.IP == ip.IP })
		}
	}
	if nodeID != "" && nodeID != "local" {
		return overview, err
	}
	tick, _ := s.Hub.Current()
	overview.KPI.QPS += tick.QPS
	return overview, err
}

func (s *Server) changeSite(r *http.Request) (any, error) {
	s.write.Lock()
	defer s.write.Unlock()
	sites, err := s.Store.Sites()
	if err != nil {
		return nil, err
	}
	idx := -1
	now := time.Now().UTC()
	settings, err := s.Store.Settings()
	if err != nil {
		return nil, err
	}
	old := model.Site{
		ID: model.NewID("site"), CreatedAt: now, Mode: "protect", Enabled: true,
		Engines: model.Engines{Coraza: true, Semantic: true, CC: true}, CertStatus: "none",
		WaitingRoom: model.DefaultWaitingRoom(), DynamicEncrypt: model.DefaultDynamicEncrypt(),
	}
	model.NormalizeSite(&old)
	if r.Method != "POST" {
		for i, site := range sites {
			if site.ID == r.PathValue("id") {
				idx, old = i, site
				break
			}
		}
		if idx < 0 {
			return nil, storage.ErrNotFound
		}
	}
	next := append([]model.Site(nil), sites...)
	edited := old
	if old.WaitingRoom.RequireChallenge != nil {
		edited.WaitingRoom.RequireChallenge = new(*old.WaitingRoom.RequireChallenge)
	}
	edited.BotMonitor = old.BotMonitor.Normalized()
	edited.ImportReview = slices.Clone(old.ImportReview)
	edited.Maintenance.AllowIPs = slices.Clone(old.Maintenance.AllowIPs)
	edited.Domains = append([]string(nil), old.Domains...)
	edited.ListenAddresses = slices.Clone(old.ListenAddresses)
	edited.DynamicEncrypt.ExcludePaths = append([]string{}, old.DynamicEncrypt.ExcludePaths...)
	var persist func() error
	if r.Method == "DELETE" {
		if currentUser(r).Role != "admin" && managedRoutes(old) {
			return nil, advancedForbidden
		}
		if currentUser(r).Role != "admin" && hasStaticRoute(old) {
			return nil, staticSiteForbidden
		}
		state, err := s.Store.EmergencyStatus()
		if err != nil {
			return nil, err
		}
		if slices.Contains(state.SiteIDs, old.ID) {
			return nil, bad("请先恢复常态再删除受保护的站点")
		}
		next = append(next[:idx], next[idx+1:]...)
		persist = func() error { return s.Store.DeleteSite(old.ID) }
	} else {
		if r.Method == "PATCH" {
			if old.Stream != nil {
				return nil, bad("四层透传不支持切换 HTTP 防护模式")
			}
			patch := model.ModeChange{Engines: &edited.Engines, Maintenance: &edited.Maintenance}
			if err := decode(r, &patch); err != nil {
				return nil, err
			}
			edited.Mode = patch.Mode
		} else {
			// Distinguish explicit opt-in from an unrelated edit of an existing
			// auto-TLS site while issuance is suspended.
			input := struct {
				*model.Site
				VibeGuard       json.RawMessage         `json:"vibe_guard"`
				AuthGate        authGateInput           `json:"auth_gate"`
				AutoTLS         *bool                   `json:"auto_tls"`
				Upstream        *string                 `json:"upstream"`
				Upstreams       *[]model.Upstream       `json:"upstreams"`
				Routes          *[]model.PathRoute      `json:"routes"`
				SemanticEditors *[]model.SemanticEditor `json:"semantic_editors"`
				Traps           model.TrapConfig        `json:"traps"`
				Web             *model.WebConfig        `json:"web"`
				Stream          *model.StreamConfig     `json:"stream"`
				ClearWeb        bool                    `json:"clear_web"`
				ClearKeyPEM     bool                    `json:"clear_key_pem"`
			}{Site: &edited, AuthGate: authGateInput{AuthGateConfig: old.AuthGate}}
			if err := decode(r, &input); err != nil {
				return nil, err
			}
			if edited.WaitingRoom.RequireChallenge == nil && old.WaitingRoom.RequireChallenge != nil {
				return nil, bad("waiting_room.require_challenge must be a boolean")
			}
			if len(input.VibeGuard) > 0 {
				if err := applyVibeGuard(&edited.VibeGuard, input.VibeGuard); err != nil {
					return nil, err
				}
			}
			if edited.SmartBan != old.SmartBan && currentUser(r).Role != "admin" {
				return nil, &clientError{403, "仅管理员可修改智能封禁"}
			}
			if input.Web != nil {
				edited.Web = input.Web
			}
			if input.ClearWeb {
				edited.Web = nil
			}
			if input.Stream != nil {
				edited.Stream = input.Stream
			}
			edited.KeyPEMSet = false // Response-only flag, never trust an echoed value.
			switch {
			case input.ClearKeyPEM:
				if currentUser(r).Role != "admin" {
					return nil, &clientError{http.StatusForbidden, "insufficient permissions"}
				}
				edited.KeyPEM = ""
			case edited.KeyPEM == "" && edited.TLSEnabled && edited.CertPEM != "" && edited.CertPEM == old.CertPEM:
				edited.KeyPEM = old.KeyPEM
			case edited.KeyPEM == old.KeyPEM && (old.TLSEnabled && !edited.TLSEnabled || old.CertPEM != "" && edited.CertPEM == ""):
				edited.KeyPEM = ""
			}
			if err := input.AuthGate.apply(&edited); err != nil {
				return nil, err
			}
			// A legacy single-URL edit replaces a previous pool. When
			// both fields are present the explicit pool wins.
			if input.Upstream != nil {
				edited.Upstream = *input.Upstream
				edited.Upstreams = nil
			}
			if input.Upstreams != nil {
				edited.Upstreams = *input.Upstreams
				if len(edited.Upstreams) == 0 && input.Upstream == nil {
					// An explicitly emptied pool must not resurrect the old default.
					edited.Upstream = ""
				}
			}
			if input.Routes != nil {
				// Decode replacements into new storage so old remains a reliable
				// permission baseline, including nested path upstreams.
				edited.Routes = *input.Routes
			}
			// Fields can be updated separately. Decoding into new storage keeps
			// the previous list intact when the edit is rejected.
			if input.Traps.Mode != "" {
				edited.Traps.Mode = input.Traps.Mode
			}
			if input.Traps.Paths != nil {
				edited.Traps.Paths = input.Traps.Paths
			}
			if input.SemanticEditors != nil {
				edited.SemanticEditors = *input.SemanticEditors
			}
			// Resolve a saved client key only after all origin pools and the
			// deployment scope have been decoded, including legacy edits.
			if input.Web == nil && edited.Web != nil && edited.Web.OriginTLS.KeyPEM != "" {
				edited.Web = new(*edited.Web)
				edited.Web.OriginTLS.KeyPEM = ""
			}
			restoreOriginKey(&edited, old)
			if input.AutoTLS != nil {
				edited.AutoTLS = *input.AutoTLS
			}
			if currentUser(r).Role != "admin" {
				var previous *model.Site
				if idx >= 0 {
					previous = &old
				}
				if err := validateOperatorRoutes(previous, edited); err != nil {
					return nil, err
				}
			}
			if len(old.ImportReview) > 0 && currentUser(r).Role != "admin" && !slices.Equal(old.ImportReview, edited.ImportReview) {
				return nil, advancedForbidden
			}
			if edited.Enabled && len(edited.ImportReview) > 0 {
				return nil, bad("请先编辑站点并确认已核对导入配置")
			}
			if (input.AutoTLS != nil && *input.AutoTLS || !old.Enabled && edited.Enabled && edited.AutoTLS) && !settings.AutoTLSOpen {
				return nil, bad("管理员尚未开放自动证书申请，请先在系统设置中开启")
			}
		}
		edited.ID, edited.CreatedAt, edited.UpdatedAt = old.ID, old.CreatedAt, now
		if !isLocalSite(edited) {
			if _, err := s.Store.FleetNode(edited.NodeID); errors.Is(err, storage.ErrNotFound) {
				return nil, bad("unknown node_id")
			} else if err != nil {
				return nil, err
			}
		}
		edited.Requests24h, edited.Blocked24h = old.Requests24h, old.Blocked24h
		if strings.TrimSpace(edited.Name) == "" {
			return nil, bad("name required")
		}
		if err := validateFeatures(edited); err != nil {
			return nil, err
		}
		model.NormalizeSite(&edited)
		if err := proxy.ValidateSite(edited); err != nil {
			return nil, bad(err.Error())
		}
		s.proxy.CertStatus(r.Context(), edited).Apply(&edited)
		edited.WaitingRoomStats = model.WaitingRoomStats{}
		if idx < 0 {
			next = append(next, edited)
		} else {
			next[idx] = edited
		}
		persist = func() error { return s.Store.SaveSite(edited) }
	}
	policy, err := s.loadPolicy()
	if err != nil {
		return nil, err
	}
	policy.Sites = next
	publish, err := s.pipeline.Prepare(policy)
	if err != nil {
		return nil, bad(err.Error())
	}
	if err := s.applySites(next, settings, func() error {
		if err := persist(); err != nil {
			return err
		}
		publish()
		return nil
	}); err != nil {
		return nil, err
	}
	if r.Method == "DELETE" {
		return struct{}{}, nil
	}
	view := observationView{server: s}
	view.certificate(r.Context(), edited, "").Apply(&edited)
	view.health(&edited, "")
	edited.WaitingRoomStats = s.waitingRoomStats(edited)
	redactSite(&edited)
	return edited, nil
}
