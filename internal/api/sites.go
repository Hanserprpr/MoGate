package api

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/net/idna"
	"mogate/internal/model"
	"mogate/internal/proxy"
)

func managedRoutes(site model.Site) bool {
	// An editor grants context to one endpoint. Moving that endpoint to a
	// different application changes the scope of the administrator's decision.
	if len(site.SemanticEditors) != 0 {
		return true
	}
	// Port-only Nginx blocks use the IPv4 wildcard. Keep ordinary public
	// proxy imports available to operators, without allowing IP rebinding.
	if site.Web != nil || site.Stream != nil || len(site.ListenAddresses) > 1 || len(site.ListenAddresses) == 1 && site.ListenAddresses[0] != "0.0.0.0" {
		return true
	}
	return slices.ContainsFunc(site.Routes, func(r model.PathRoute) bool {
		return r.Status != 0 || r.App != nil || r.Redirect != nil || r.Regex || r.IgnoreCase || r.Priority || len(r.When) > 0 || r.Policy != nil
	})
}

func hasStaticRoute(site model.Site) bool {
	return slices.ContainsFunc(site.Routes, func(r model.PathRoute) bool { return r.Root != "" })
}

var advancedForbidden = &clientError{http.StatusForbidden, "高级路由、语义编辑器、应用网关和四层转发仅管理员可配置"}

var staticSiteForbidden = &clientError{http.StatusForbidden, "运维员不可创建、删除或修改静态托管站点的路由、绑定和启用状态，请联系管理员配置"}

// A more specific proxy route can hide part of a static tree. Removing that
// route also changes which files are exposed, even if no root string changes.
func validateOperatorRoutes(oldSite *model.Site, next model.Site) error {
	if oldSite == nil && len(next.SemanticEditors) != 0 || oldSite != nil && !slices.Equal(oldSite.SemanticEditors, next.SemanticEditors) {
		return &clientError{http.StatusForbidden, "语义编辑器仅管理员可配置"}
	}
	if oldSite != nil && !slices.Equal(oldSite.ListenAddresses, next.ListenAddresses) {
		return advancedForbidden
	}
	advanced := managedRoutes(next) || oldSite != nil && managedRoutes(*oldSite)
	if advanced {
		if oldSite == nil || !reflect.DeepEqual(next.Web, oldSite.Web) || !reflect.DeepEqual(next.Stream, oldSite.Stream) ||
			oldSite.TLSEnabled != next.TLSEnabled || oldSite.AutoTLS != next.AutoTLS || oldSite.HTTP3Enabled != next.HTTP3Enabled ||
			oldSite.ForceHTTPS != next.ForceHTTPS || oldSite.HTTPSPort != next.HTTPSPort || oldSite.LBStrategy != next.LBStrategy ||
			oldSite.HealthCheck != next.HealthCheck ||
			oldSite.CertPEM != next.CertPEM || oldSite.KeyPEM != next.KeyPEM {
			return advancedForbidden
		}
	}
	if advanced || hasStaticRoute(next) || oldSite != nil && hasStaticRoute(*oldSite) {
		forbidden := staticSiteForbidden
		if advanced {
			forbidden = advancedForbidden
		}
		if oldSite == nil || oldSite.NodeID != next.NodeID || oldSite.ListenPort != next.ListenPort ||
			!slices.Equal(oldSite.Domains, next.Domains) || oldSite.Enabled != next.Enabled {
			return forbidden
		}
		normalized := next
		model.NormalizeSite(&normalized)
		if !reflect.DeepEqual(oldSite.Routes, normalized.Routes) || !slices.Equal(oldSite.Upstreams, normalized.Upstreams) {
			return forbidden
		}
	}

	// An existing private origin can be reordered only in the same pool on
	// the same node. In particular, never promote a path to a default origin.
	type binding struct {
		path                    string
		exact, strip, autoSlash bool
		autoSlashCode           int
		url                     string
	}
	existing := make(map[binding]bool)
	if oldSite != nil && oldSite.NodeID == next.NodeID {
		existing[binding{url: oldSite.Upstream}] = true
		for _, u := range oldSite.Upstreams {
			existing[binding{url: u.URL}] = true
		}
		for _, route := range oldSite.Routes {
			for _, u := range route.Upstreams {
				existing[binding{route.Path, route.Exact, route.StripPrefix, route.AutoSlash, route.AutoSlashCode, u.URL}] = true
			}
		}
	}
	check := func(b binding) error {
		if b.url != "" && existing[b] {
			return nil
		}
		u, err := url.Parse(b.url)
		if err != nil || !allowedOperatorHost(u.Hostname()) {
			return &clientError{http.StatusForbidden, "运维员不可将站点上游指向本机、内网或元数据地址，请联系管理员配置"}
		}
		return nil
	}
	// Check the legacy field before NormalizeSite overwrites it.
	if next.Upstream != "" {
		if err := check(binding{url: next.Upstream}); err != nil {
			return err
		}
	}
	for _, u := range next.Upstreams {
		if err := check(binding{url: u.URL}); err != nil {
			return err
		}
	}
	for _, route := range next.Routes {
		for _, u := range route.Upstreams {
			if err := check(binding{route.Path, route.Exact, route.StripPrefix, route.AutoSlash, route.AutoSlashCode, u.URL}); err != nil {
				return err
			}
		}
	}
	return nil
}

func allowedOperatorHost(host string) bool {
	if !strings.Contains(host, ":") {
		ascii, err := idna.Lookup.ToASCII(host)
		if err != nil {
			return false
		}
		host = strings.TrimRight(ascii, ".")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == "" && publicDestination(netip.AddrPortFrom(ip, 0).String())
	}
	switch host {
	case "", "localhost", "local", "internal", "metadata.goog", "instance-data":
		return false
	}
	if strings.Contains(host, ":") || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return false
	}
	// Reject ambiguous numeric hosts altogether. Resolvers can interpret
	// one to four decimal, octal or hex parts as legacy IPv4 addresses.
	for part := range strings.SplitSeq(host, ".") {
		if _, err := strconv.ParseUint(part, 0, 64); err != nil {
			if _, err := strconv.ParseUint(part, 10, 64); err != nil {
				return true
			}
		}
	}
	return false
}

// Legacy PUTs set all four classes. New clients may update a single class.
func applyVibeGuard(v *model.VibeGuardConfig, raw json.RawMessage) error {
	var fields struct {
		Legacy  *string         `json:"ai_bot_policy"`
		Classes json.RawMessage `json:"ai_bot_policies"`
	}
	if json.Unmarshal(raw, &fields) != nil || json.Unmarshal(raw, v) != nil {
		return bad("invalid vibe_guard configuration")
	}
	if fields.Legacy != nil && fields.Classes == nil {
		v.AIBotPolicies = model.AIBotPolicies{}
	}
	if fields.Classes != nil {
		var actions map[string]string
		if json.Unmarshal(fields.Classes, &actions) != nil || actions == nil {
			return bad("invalid ai_bot_policies")
		}
		for key, action := range actions {
			if (key != "search" && key != "training" && key != "user" && key != "other") || action == "" {
				return bad("invalid ai_bot_policies")
			}
		}
	}
	return nil
}

func validateFeatures(site model.Site) error {
	if err := site.BotMonitor.Validate(); err != nil {
		return bad(err.Error())
	}
	if err := model.ValidateSemanticEditors(site.SemanticEditors); err != nil {
		return bad(err.Error())
	}
	if !site.BotChallenge.Valid() {
		return bad("invalid bot_challenge configuration")
	}
	if site.CRSOverride.ParanoiaLevel < 1 || site.CRSOverride.ParanoiaLevel > 4 || site.CRSOverride.AnomalyThreshold < 1 {
		return bad("invalid crs_override configuration")
	}
	if site.HealthCheck.IntervalSec < 1 || site.HealthCheck.TimeoutSec < 1 || site.HealthCheck.Path == "" {
		return bad("invalid health_check configuration")
	}
	if site.Stream != nil && site.SmartBan {
		return bad("四层透传不支持智能封禁")
	}
	if !site.VibeGuard.Valid() {
		return bad("invalid vibe_guard configuration")
	}
	if err := site.Traps.Validate(); err != nil {
		return bad(err.Error())
	}
	for _, prefix := range site.DLP.ExcludePaths {
		if !strings.HasPrefix(prefix, "/") {
			return bad("invalid dlp.exclude_paths")
		}
	}
	if site.DLP.Action != "mask" && site.DLP.Action != "block" {
		return bad("invalid dlp.action")
	}
	c := site.WaitingRoom
	if c.MaxConcurrent < 1 || c.SessionTTLSec < 1 || c.QueueTimeoutSec < 1 ||
		c.SessionTTLSec > 1<<31-1 || c.QueueTimeoutSec > 1<<31-1 ||
		!(strings.HasPrefix(c.PathPattern, "/") || c.PathPattern == "*") {
		return bad("invalid waiting_room configuration")
	}
	for _, p := range site.DynamicEncrypt.ExcludePaths {
		if !strings.HasPrefix(p, "/") {
			return bad("invalid dynamic_encrypt.exclude_paths")
		}
	}
	return nil
}

func isLocalSite(site model.Site) bool {
	return site.NodeID == "" || site.NodeID == "local" || site.NodeID == "*"
}

func localSites(sites []model.Site) []model.Site {
	local := make([]model.Site, 0, len(sites))
	for _, site := range sites {
		if isLocalSite(site) {
			local = append(local, site)
		}
	}
	return local
}

// All callers hold write. Distinguish a rejected listener configuration
// from a storage failure without publishing an uncommitted route.
func (s *Server) applySites(sites []model.Site, settings model.Settings, save func() error) error {
	var bindings model.ListenerSet
	for _, site := range sites {
		if !site.Enabled {
			continue
		}
		if conflict := bindings.Conflict(site); conflict != "" {
			return bad(conflict)
		}
		bindings.Add(site)
	}
	var saveErr error
	err := s.proxy.ReloadConfig(localSites(sites), settings, s.Store.DataDir(), func() error {
		saveErr = save()
		return saveErr
	})
	if saveErr != nil {
		return saveErr
	}
	if err != nil {
		return bad(err.Error())
	}
	s.scheduleCertCheck()
	return nil
}

func (s *Server) listSites(r *http.Request) (any, error) {
	target := r.URL.Query().Get("traffic_node_id")
	sites, err := s.Store.SitesWithTraffic(target)
	if err != nil {
		return nil, err
	}
	rooms := roomView{server: s}
	view := observationView{server: s}
	for i := range sites {
		view.certificate(r.Context(), sites[i].Site, target).Apply(&sites[i].Site)
		view.health(&sites[i].Site, target)
		sites[i].WaitingRoomStats = rooms.stats(sites[i].Site, target)
		redactSite(&sites[i].Site)
	}
	return items(sites, nil)
}

func (s *Server) certStatus(r *http.Request) (any, error) {
	site, err := s.runtimeSite(r)
	if err != nil {
		return nil, err
	}
	view := observationView{server: s}
	return view.certificate(r.Context(), site, r.URL.Query().Get("node_id")), nil
}

func (s *Server) roomStats(r *http.Request) (any, error) {
	site, err := s.Store.Site(r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	return s.waitingRoomStats(site), nil
}

func (s *Server) clearRoom(r *http.Request) (any, error) {
	if r.URL.Query().Has("node_id") || r.URL.Query().Has("traffic_node_id") {
		return nil, bad("清空等候室会影响该站点的全部部署，不支持按节点清空。")
	}
	return struct{}{}, s.clearWaitingRoom(r.Context(), r.PathValue("id"))
}

func (s *Server) encryptPreview(r *http.Request) (any, error) {
	site, err := s.Store.Site(r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	input := struct {
		Sample      *string `json:"sample_html"`
		EncryptHTML bool    `json:"encrypt_html"`
		AntiDebug   bool    `json:"anti_debug"`
	}{EncryptHTML: site.DynamicEncrypt.EncryptHTML, AntiDebug: site.DynamicEncrypt.AntiDebug}
	if err = decode(r, &input); err != nil {
		return nil, err
	}
	if input.Sample == nil {
		return nil, bad("sample_html required")
	}
	preview, err := proxy.EncryptPreview(*input.Sample, input.EncryptHTML, input.AntiDebug)
	if err != nil {
		return nil, bad(err.Error())
	}
	return preview, nil
}

// Only this input type accepts plaintext. A client cannot set a hash or
// overwrite the stored credential by echoing a redacted site document.
type authGateInput struct {
	model.AuthGateConfig
	Password string `json:"password"`
}

func (in authGateInput) apply(site *model.Site) error {
	in.PasswordHash = site.AuthGate.PasswordHash
	if in.Password != "" {
		hash, err := bcrypt.GenerateFromPassword([]byte(in.Password), bcrypt.DefaultCost)
		if err != nil {
			return bad("invalid auth_gate.password (maximum 72 bytes)")
		}
		in.PasswordHash = string(hash)
	}
	in.PasswordSet = in.PasswordHash != ""
	site.AuthGate = in.AuthGateConfig
	return nil
}

func redactSite(site *model.Site) {
	site.AuthGate.Redact()
	site.KeyPEMSet = site.KeyPEM != ""
	site.KeyPEM = ""
	redactOriginKey(site)
}

func redactOriginKey(site *model.Site) {
	if site.Web != nil {
		site.Web = new(*site.Web)
		site.Web.OriginTLS.KeyPEMSet = site.Web.OriginTLS.KeyPEM != ""
		site.Web.OriginTLS.KeyPEM = ""
	}
}

// An omitted private key can only be reused for previously authorized
// HTTPS destinations. A path change on the same authority is harmless.
func originKeyScope(site model.Site) map[string]bool {
	hosts := make(map[string]bool)
	add := func(raw string) {
		u, err := url.Parse(raw)
		if err == nil && u.Scheme == "https" {
			hosts[strings.ToLower(u.Host)] = true
		}
	}
	if len(site.Upstreams) == 0 {
		add(site.Upstream)
	}
	for _, node := range site.Upstreams {
		add(node.URL)
	}
	for _, route := range site.Routes {
		for _, node := range route.Upstreams {
			add(node.URL)
		}
	}
	return hosts
}

func restoreOriginKey(site *model.Site, old model.Site) {
	if site.Web == nil {
		return
	}
	cfg := &site.Web.OriginTLS
	cfg.KeyPEMSet = false
	if old.Web == nil || cfg.KeyPEM != "" || cfg.CertPEM == "" {
		return
	}
	prev := old.Web.OriginTLS
	if cfg.CertPEM != prev.CertPEM || cfg.CAPEM != prev.CAPEM || cfg.ServerName != prev.ServerName ||
		(site.NodeID != old.NodeID && (site.NodeID != "" && site.NodeID != "local" || old.NodeID != "" && old.NodeID != "local")) {
		return
	}
	allowed := originKeyScope(old)
	for host := range originKeyScope(*site) {
		if !allowed[host] {
			return
		}
	}
	cfg.KeyPEM = prev.KeyPEM
}

// A broadcast site is installed on the hub and every agent. Only such
// sites allow a different target to be selected in the console.
func (s *Server) runtimeSite(r *http.Request) (model.Site, error) {
	site, err := s.Store.Site(r.PathValue("id"))
	if err != nil {
		return site, err
	}
	id := r.URL.Query().Get("node_id")
	if id == "" || id == site.NodeID || id == "local" && isLocalSite(site) {
		return site, nil
	}
	if site.NodeID != "*" || s.fleetManaged.Load() != nil {
		return model.Site{}, bad("站点未部署在指定节点")
	}
	site.NodeID = id
	return site, nil
}

func assignedTo(site model.Site, node string) bool {
	return site.NodeID == node || site.NodeID == "*"
}

// Caches and access logs belong to the serving node. A hub must not return
// a successful remote purge when it only has a configuration snapshot.
func (s *Server) siteRuntime(r *http.Request) (any, error) {
	site, err := s.runtimeSite(r)
	if err != nil {
		return nil, err
	}
	local := isLocalSite(site)
	clearAll := r.Method == http.MethodPost
	if clearAll && (!local || site.Stream != nil) {
		return nil, bad("请在提供 HTTP 服务的节点上清除缓存")
	}
	if !local {
		return s.remoteRuntime(site, model.FleetRuntimeQuery{SiteID: site.ID}, false)
	}
	return runtimeView{Local: true, runtimeMetrics: s.metricsForSite(site, clearAll)}, nil
}

func (s *Server) accessLogs(r *http.Request) (any, error) {
	site, err := s.runtimeSite(r)
	if err != nil {
		return nil, err
	}
	if site.Stream != nil {
		return nil, bad("访问日志仅适用于 HTTP 站点")
	}
	q := r.URL.Query()
	limit, status := 100, 0
	if v := q.Get("limit"); v != "" {
		limit, err = strconv.Atoi(v)
		if err != nil || limit < 1 || limit > 500 {
			return nil, bad("limit 必须在 1 到 500 之间")
		}
	}
	if v := q.Get("status"); v != "" {
		status, err = strconv.Atoi(v)
		if err != nil || status < 100 || status > 599 {
			return nil, bad("status 必须是有效的 HTTP 状态码")
		}
	}
	if len(q.Get("q")) > 512 {
		return nil, bad("查询关键词过长")
	}
	start, end, err := logRange(r)
	if err != nil {
		return nil, err
	}
	window := model.LogWindow{DetailID: q.Get("detail_id"), Cursor: q.Get("cursor"), Country: strings.ToUpper(q.Get("country")), Method: q.Get("method"), EventID: q.Get("event_id")}
	if !start.IsZero() {
		window.Start = start.UnixNano()
	}
	if !end.IsZero() {
		window.End = end.UnixNano()
	}
	if q.Has("detail_id") {
		if window.DetailID == "" || q.Get("q") != "" || status != 0 || q.Has("limit") && limit != 1 {
			return nil, bad("请提供单条访问记录的位置与请求 ID")
		}
		limit = 1
	}
	if !proxy.ValidLogWindow(window) {
		return nil, bad("无效的访问日志筛选或分页位置")
	}
	if !isLocalSite(site) {
		if limit > 100 {
			return nil, bad("远程访问日志每次最多查询 100 条")
		}
		return s.remoteRuntime(site, model.FleetRuntimeQuery{SiteID: site.ID, Logs: true, LogWindow: window, Keyword: q.Get("q"), Status: status, Limit: limit}, q.Get("refresh") == "1")
	}
	return s.proxy.AccessLogs(r.Context(), s.Store.DataDir(), site.ID, q.Get("q"), status, limit, window)
}
