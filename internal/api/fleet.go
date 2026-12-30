package api

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/net/idna"

	"mogate/internal/fleet"
	"mogate/internal/model"
	"mogate/internal/storage"
)

func (s *Server) SetHubCertPin(pin string) { s.hubCertPin.Store(&pin) }

func (s *Server) certPin() string {
	if pin := s.hubCertPin.Load(); pin != nil {
		return *pin
	}
	return ""
}

func (s *Server) SetFleetManaged(cfg *model.FleetAgentConfig) {
	s.pipeline.SetFleetManaged(cfg != nil)
	if cfg == nil {
		s.fleetManaged.Store(nil)
		return
	}
	// The API needs only public identity, never the agent's bearer credential.
	s.fleetManaged.Store(&model.FleetAgentConfig{
		HubURL: cfg.HubURL, NodeID: cfg.NodeID, NodeName: cfg.NodeName, HubCertPin: cfg.HubCertPin,
	})
}

var managedReadOnly = &clientError{http.StatusForbidden, "当前节点已接入主控纳管，请在主控控制台修改策略（本地仅只读查看）"}

func (s *Server) hubOnly(fn endpoint) endpoint {
	return func(r *http.Request) (any, error) {
		if s.fleetManaged.Load() != nil {
			return nil, managedReadOnly
		}
		return fn(r)
	}
}

func (s *Server) FleetSnapshotMetrics() (activeSites int, dlp model.DLPStats) {
	sites, err := s.Store.Sites()
	if err != nil {
		log.Printf("fleet: read active sites: %v", err)
	}
	for _, site := range sites {
		if site.Enabled && isLocalSite(site) {
			activeSites++
		}
	}
	return activeSites, s.proxy.DLPStats()
}

func (s *Server) fleetNodes(*http.Request) (any, error) {
	rev, err := s.Store.PolicyRevision()
	if err != nil {
		return nil, err
	}
	summary := model.FleetSummary{Mode: "hub", PolicyRevision: rev}
	pin := s.certPin()
	nodes := []model.FleetNode{}
	if cfg := s.fleetManaged.Load(); cfg != nil {
		summary.Mode, summary.HubURL = "agent", cfg.HubURL
		summary.NodeID, summary.NodeName = cfg.NodeID, cfg.NodeName
		pin = cfg.HubCertPin
	} else {
		nodes, err = s.Store.FleetNodes()
		if err != nil {
			return nil, err
		}
		summary.TotalNodes = len(nodes)
		for i := range nodes {
			n := &nodes[i]
			if n.LastSeenAt == nil || time.Since(*n.LastSeenAt) > 45*time.Second {
				n.Status = "offline"
				summary.OfflineNodes++
				continue
			}
			if n.LastError != "" {
				n.Status = "error"
				summary.ErrorNodes++
			} else {
				n.Status = "online"
				summary.OnlineNodes++
			}
			n.Transport = "heartbeat"
			if s.fleetStreams.connected(n.ID) {
				n.Transport = "wss"
			}
			summary.TotalQPS += n.QPS
			summary.TotalBlockedPS += n.BlockedPS
			summary.TotalMemoryMB += n.MemoryRSSMB
		}
		s.fleetBans.mu.Lock()
		merged, _, err := s.refreshFleetBans()
		s.fleetBans.mu.Unlock()
		if err != nil {
			return nil, err
		}
		summary.SharedDynamicBans = len(merged)
	}
	return map[string]any{"summary": summary, "items": nodes, "hub_cert_pin": pin}, nil
}

func (s *Server) fleetTokens(*http.Request) (any, error) {
	tokens, err := s.Store.FleetJoinTokens()
	if err != nil {
		return nil, err
	}
	defaults, err := s.Store.FleetJoinDefaults()
	if err != nil {
		return nil, err
	}
	if defaults.TLSMode == "" {
		defaults.TLSMode = defaultJoinMode(s.certPin())
	}
	return map[string]any{"items": tokens, "join_defaults": defaults}, nil
}

func fleetHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

type fleetTokenResponse struct {
	ID         string    `json:"id"`
	Token      string    `json:"token"`
	ExpiresAt  time.Time `json:"expires_at"`
	HubURL     string    `json:"hub_url"`
	TLSMode    string    `json:"tls_mode"`
	HubCertPin string    `json:"hub_cert_pin"`
	Command    string    `json:"command"`
}

func shellArg(v string) string {
	return "'" + strings.ReplaceAll(v, "'", "'\\''") + "'"
}

func fleetJoinCommand(hubURL, secret, pin, name, group string) string {
	const repo = "Hanserprpr/MoGate"
	const tag = "v" + model.Version
	// Fetch the entire tagged installer before running it. Feeding bash via stdin
	// prevents the installer from using offline assets in the caller's directory.
	// mogate-ctl handles its own sudo escalation on existing and fresh installs.
	command := `(ctl=/usr/local/bin/mogate-ctl; if [ ! -x "$ctl" ]; then ` +
		`installer=$(curl -q -fsSL --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/` + repo + `/` + tag + `/deploy/install.sh) || exit 1; ` +
		`[ -n "$installer" ] || { echo '安装脚本为空' >&2; exit 1; }; ` +
		`set --; if [ "$(id -u)" != 0 ]; then set -- sudo --; fi; ` +
		`printf '%s\n' "$installer" | "$@" bash -s -- --non-interactive --no-demo-site --repo ` + repo + ` --version ` + tag +
		`; fi && "$ctl" fleet join --hub ` + shellArg(hubURL) + " --token " + shellArg(secret)
	if pin != "" {
		command += " --pin " + shellArg(pin)
	}
	if name != "" {
		command += " --name=" + shellArg(name)
	}
	if group != "" {
		command += " --group=" + shellArg(group)
	}
	return command + ")"
}

func defaultJoinMode(pin string) string {
	if pin == "" {
		return "https"
	}
	return "hub_pin"
}

var joinHost = idna.New(idna.MapForLookup(), idna.VerifyDNSLength(true))
var joinFingerprint = regexp.MustCompile(`(?i)^([a-f0-9]{64}|[a-f0-9]{2}(:[a-f0-9]{2}){31})$`)

// Use an explicit HTTPS origin. A reverse proxy may replace Host, and its
// forwarding headers are not a trusted source of a registration destination.
func joinOrigin(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	invalid := bad("请填写有效的 HTTPS 主控地址，仅包含域名或 IP 和可选端口")
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		strings.ContainsAny(raw, "?#%") || (u.Path != "" && u.Path != "/") || strings.HasSuffix(u.Host, ":") {
		return "", invalid
	}
	host := u.Hostname()
	if strings.HasPrefix(u.Host, "[") {
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.Is6() {
			return "", invalid
		}
		host = "[" + ip.String() + "]"
	} else {
		host, err = joinHost.ToASCII(host)
		if err != nil || host == "" || host == "." {
			return "", invalid
		}
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", invalid
		}
		host += ":" + strconv.Itoa(int(n))
	}
	return "https://" + host, nil
}

func joinPin(cfg *model.FleetJoinDefaults, hubPin string) (string, error) {
	if cfg.TLSMode != "custom_pin" && cfg.CustomPin != "" {
		return "", bad("仅自定义证书指纹模式可填写指纹")
	}
	switch cfg.TLSMode {
	case "hub_pin":
		if hubPin == "" {
			return "", bad("主控未配置 HTTPS 证书，请选择其他验证方式")
		}
		return hubPin, nil
	case "https":
		return "", nil
	case "custom_pin":
		pin := strings.TrimSpace(cfg.CustomPin)
		if !joinFingerprint.MatchString(pin) {
			return "", bad("请填写 64 位十六进制 SHA-256 指纹，可用冒号分隔每个字节")
		}
		cfg.CustomPin = strings.ToLower(strings.ReplaceAll(pin, ":", ""))
		return cfg.CustomPin, nil
	default:
		return "", bad("请选择证书验证方式")
	}
}

func (s *Server) createFleetToken(r *http.Request) (any, error) {
	var in struct {
		model.FleetJoinDefaults
		NameHint string `json:"name_hint"`
		Group    string `json:"group"`
		TTL      int    `json:"ttl_minutes"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if in.TTL == 0 {
		in.TTL = 15
	}
	if in.TTL < 1 || in.TTL > 1440 {
		return nil, bad("ttl_minutes must be between 1 and 1440")
	}
	hubPin := s.certPin()
	var save *model.FleetJoinDefaults
	if in.FleetJoinDefaults == (model.FleetJoinDefaults{}) {
		// Legacy requests have no explicit destination or verification mode.
		in.HubURL, in.TLSMode = "https://"+r.Host, defaultJoinMode(hubPin)
	} else {
		save = &in.FleetJoinDefaults
	}
	origin, err := joinOrigin(in.HubURL)
	if err != nil {
		return nil, err
	}
	in.HubURL = origin
	pin, err := joinPin(&in.FleetJoinDefaults, hubPin)
	if err != nil {
		return nil, err
	}
	now, secret := time.Now().UTC(), randomID()
	tok := model.FleetJoinToken{
		ID: model.NewID("join"), TokenHash: fleetHash([]byte(secret)), CreatedBy: currentUser(r).Username,
		NameHint: auditLabel(in.NameHint), Group: auditLabel(in.Group),
		CreatedAt: now, ExpiresAt: now.Add(time.Duration(in.TTL) * time.Minute),
	}
	if err := s.Store.CreateFleetJoinTokenWithDefaults(tok, save); err != nil {
		return nil, err
	}
	command := fleetJoinCommand(origin, secret, pin, tok.NameHint, tok.Group)
	return fleetTokenResponse{ID: tok.ID, Token: secret, ExpiresAt: tok.ExpiresAt,
		HubURL: origin, TLSMode: in.TLSMode, HubCertPin: pin, Command: command}, nil
}

func (s *Server) deleteFleetToken(r *http.Request) (any, error) {
	s.write.Lock()
	defer s.write.Unlock()
	tokens, err := s.Store.FleetJoinTokens()
	if err != nil {
		return nil, err
	}
	for _, tok := range tokens {
		if tok.ID == r.PathValue("id") && tok.UsedAt == nil {
			return struct{}{}, s.Store.DeleteFleetJoinToken(tok.ID)
		}
	}
	return nil, storage.ErrNotFound
}

func (s *Server) updateFleetNode(r *http.Request) (any, error) {
	var in struct{ Name, Group string }
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if in.Name = auditLabel(in.Name); in.Name == "" {
		return nil, bad("name required")
	}
	return s.Store.UpdateFleetNodeMeta(r.PathValue("id"), in.Name, auditLabel(in.Group))
}

func (s *Server) syncFleetNode(r *http.Request) (any, error) {
	s.fleetBans.mu.Lock()
	defer s.fleetBans.mu.Unlock()
	id := r.PathValue("id")
	if err := s.Store.RequestFleetNodeSync(id); err != nil {
		return nil, err
	}
	s.fleetStreams.wake(id)
	return struct{}{}, nil
}

func (s *Server) deleteFleetNode(r *http.Request) (any, error) {
	// Serialize deletion with ownership validation and heartbeat publication.
	s.write.Lock()
	defer s.write.Unlock()
	s.fleetBans.mu.Lock()
	defer s.fleetBans.mu.Unlock()
	id := r.PathValue("id")
	if err := s.Store.DeleteFleetNode(id); err != nil {
		return nil, err
	}
	delete(s.fleetBans.reports, id)
	delete(s.fleetBans.networks, id)
	s.fleetStreams.forget(id)
	s.runtimeReports.forget(id)
	s.roomReports.forget(id)
	s.observations.Delete(id)
	s.roomClears.forget(id)
	_, _, err := s.refreshFleetBans()
	return struct{}{}, err
}

// Dispatch only these exact method/path pairs outside the console mux. A node
// credential is never converted into a user session or passed to a JWT route.
func (s *Server) serveFleetNode(w http.ResponseWriter, r *http.Request) bool {
	var fn func(*http.Request, model.FleetNode) (any, error)
	switch r.Method + " " + r.URL.Path {
	case "POST /api/v1/fleet/register":
		data, err := s.hubOnly(s.registerFleetNode)(r)
		respond(w, data, err)
		return true
	case "GET /api/v1/fleet/stream":
	// Authenticate the upgrade exactly like other node requests.
	case "POST /api/v1/fleet/heartbeat":
		fn = s.fleetHeartbeat
	case "GET /api/v1/fleet/crowdsec":
		fn = func(*http.Request, model.FleetNode) (any, error) {
			return s.pipeline.FleetCrowdSecSet(), nil
		}
	case "GET /api/v1/fleet/snapshot":
		fn = s.fleetSnapshot
	case "POST /api/v1/fleet/import-nginx":
		fn = s.fleetImportNginx
	case "POST /api/v1/fleet/traffic":
		fn = s.fleetTraffic
	case "POST /api/v1/fleet/runtime":
		fn = s.receiveRuntime
	case "POST /api/v1/fleet/events":
		fn = s.fleetEvents
	default:
		return false
	}
	if s.fleetManaged.Load() != nil {
		respond(w, nil, managedReadOnly)
		return true
	}
	id := r.Header.Get("X-MoGate-Node-ID")
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || id == "" || token == "" {
		respond(w, nil, unauthorized)
		return true
	}
	node, err := s.Store.AuthenticateFleetNode(id, fleetHash([]byte(token)))
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			err = unauthorized
		}
		respond(w, nil, err)
		return true
	}
	if fn == nil {
		s.serveFleetStream(w, r, node)
		return true
	}
	data, err := fn(r, node)
	respond(w, data, err)
	return true
}

func (s *Server) registerFleetNode(r *http.Request) (any, error) {
	var req model.FleetRegisterRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if req.Token == "" {
		return nil, unauthorized
	}
	secret := randomID()
	node := model.FleetNode{
		ID: model.NewID("node"), TokenHash: fleetHash([]byte(secret)), IP: s.proxy.ClientIP(r),
		Name: auditLabel(req.Name), Group: auditLabel(req.Group), Version: auditLabel(req.Version),
		EngineVersion: auditLabel(req.EngineVersion), OSArch: auditLabel(req.OSArch),
	}
	s.write.Lock()
	defer s.write.Unlock()
	rev, err := s.Store.ConsumeFleetJoinToken(fleetHash([]byte(req.Token)), time.Now().UTC(), node)
	if errors.Is(err, storage.ErrNotFound) {
		return nil, unauthorized
	}
	if err != nil {
		return nil, err
	}
	// The CLI passes the hints explicitly. Also honor them for bare-token joins.
	if node.Name == "" || node.Group == "" {
		tokens, err := s.Store.FleetJoinTokens()
		if err == nil {
			for _, tok := range tokens {
				if tok.UsedByNode == node.ID {
					name, group := cmp.Or(node.Name, tok.NameHint, node.ID), cmp.Or(node.Group, tok.Group)
					if name != node.Name || group != node.Group {
						_, err = s.Store.UpdateFleetNodeMeta(node.ID, name, group)
						if err == nil {
							node.Name = name
						}
					}
					break
				}
			}
		}
		if err != nil {
			log.Printf("fleet: apply join hints: %v", err)
		}
	}
	if err := s.Store.RecordAudit(storage.AuditLog{Action: "fleet.node.join", Status: "success", Username: node.ID,
		Target: node.ID, ClientIP: node.IP, Detail: "POST /fleet/register"}); err != nil {
		log.Printf("fleet: record join audit: %v", err)
	}
	return model.FleetRegisterResponse{NodeID: node.ID, NodeName: node.Name, NodeToken: secret, PolicyRevision: rev}, nil
}

// Hold mu through publication so an older heartbeat cannot overwrite a newer
// ban set or restore a deleted node's report. Published slices are immutable.
type fleetBanRegistry struct {
	mu       sync.Mutex
	networks map[string]networkReport
	reports  map[string][]model.FleetBan
	cleared  map[string]time.Time
	hash     string
}

func fleetAddress(raw string) string {
	raw = strings.TrimSpace(raw)
	if a, err := netip.ParseAddr(raw); err == nil && a.Zone() == "" {
		return a.Unmap().String()
	}
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		return ""
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return ""
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.Masked().String()
}

func keepFleetBan(dst map[string]model.FleetBan, b model.FleetBan) {
	prev, ok := dst[b.IPCIDR]
	if !ok || b.ExpiresAt.After(prev.ExpiresAt) || b.ExpiresAt.Equal(prev.ExpiresAt) &&
		cmp.Or(cmp.Compare(b.NodeID, prev.NodeID), cmp.Compare(b.Source, prev.Source), cmp.Compare(b.Reason, prev.Reason)) < 0 {
		dst[b.IPCIDR] = b
	}
}

func sortedFleetBans(bans map[string]model.FleetBan, limit int) []model.FleetBan {
	out := make([]model.FleetBan, 0, len(bans))
	for _, b := range bans {
		out = append(out, b)
	}
	slices.SortFunc(out, func(a, b model.FleetBan) int { return cmp.Compare(a.IPCIDR, b.IPCIDR) })
	if len(out) > limit {
		out = slices.Clone(out[:limit])
	}
	return out
}

func (reg *fleetBanRegistry) report(id string, bans []model.FleetBan, now time.Time) {
	valid := make(map[string]model.FleetBan)
	for _, b := range bans {
		if !b.ExpiresAt.After(now) {
			continue
		}
		b.IPCIDR = fleetAddress(b.IPCIDR)
		if b.IPCIDR == "" || !b.ExpiresAt.After(reg.cleared[b.IPCIDR]) {
			continue
		}
		b.NodeID, b.ExpiresAt = id, b.ExpiresAt.UTC()
		b.Reason, b.Source = auditLabel(b.Reason), auditLabel(b.Source)
		keepFleetBan(valid, b)
	}
	if reg.reports == nil {
		reg.reports = make(map[string][]model.FleetBan)
	}
	reg.reports[id] = sortedFleetBans(valid, 2048)
}

// Caller holds fleetBans.mu. The local engine exports only its own decisions.
func (s *Server) refreshFleetBans() ([]model.FleetBan, string, error) {
	reg, now := &s.fleetBans, time.Now()
	for ip, until := range reg.cleared {
		if !until.After(now) {
			delete(reg.cleared, ip)
		}
	}
	reg.report("hub", s.pipeline.DynamicBans(), now)
	all := make(map[string]model.FleetBan)
	for node, report := range reg.reports {
		active := slices.DeleteFunc(report, func(b model.FleetBan) bool {
			return !b.ExpiresAt.After(now) || !b.ExpiresAt.After(reg.cleared[b.IPCIDR])
		})
		if len(active) == 0 {
			delete(reg.reports, node)
			continue
		}
		reg.reports[node] = active
		for _, b := range active {
			keepFleetBan(all, b)
		}
	}
	merged := sortedFleetBans(all, 10000)
	raw, err := json.Marshal(merged)
	if err != nil {
		return nil, "", err
	}
	hash := fleetHash(raw)
	if reg.hash != hash {
		if err := s.pipeline.SetFleetBans(merged); err != nil {
			return nil, "", err
		}
		reg.hash = hash
	}
	return merged, hash, nil
}

func (s *Server) onDynamicBan(model.FleetBan) {
	// Managed agents receive their shared table from the remote hub.
	if s.fleetManaged.Load() != nil {
		return
	}
	s.fleetBans.mu.Lock()
	defer s.fleetBans.mu.Unlock()
	if _, _, err := s.refreshFleetBans(); err != nil {
		log.Printf("fleet: refresh local bans: %v", err)
	}
}

func (s *Server) deleteFleetIP(r *http.Request) (any, error) {
	rules, err := s.Store.IPRules()
	if err != nil {
		return nil, err
	}
	data, err := s.deleteIP(r)
	if err != nil {
		return nil, err
	}
	for _, rule := range rules {
		if rule.ID != r.PathValue("id") {
			continue
		}
		ip := fleetAddress(rule.IPCIDR)
		reg := &s.fleetBans
		reg.mu.Lock()
		defer reg.mu.Unlock()
		// Ignore repeats of the revoked decision until its original expiry.
		// A new decision with a later expiry is still eligible for sharing.
		for _, bans := range reg.reports {
			for _, b := range bans {
				if b.IPCIDR == ip && b.ExpiresAt.After(reg.cleared[ip]) {
					if reg.cleared == nil {
						reg.cleared = make(map[string]time.Time)
					}
					reg.cleared[ip] = b.ExpiresAt
				}
			}
		}
		_, _, err = s.refreshFleetBans()
		break
	}
	return data, err
}

// Traffic is authenticated as node data only. It never mutates policy,
// triggers a revision bump or synthesizes an attack event.
func (s *Server) fleetTraffic(r *http.Request, node model.FleetNode) (any, error) {
	var report model.FleetTrafficReport
	if err := decode(r, &report); err != nil {
		return nil, err
	}
	if err := s.Store.SaveFleetTraffic(node.ID, report, time.Now().UTC()); err != nil {
		if errors.Is(err, storage.ErrInvalidFleetTraffic) {
			return nil, bad("invalid or outdated traffic report")
		}
		return nil, err
	}
	return struct{}{}, nil
}

func (s *Server) fleetHeartbeat(r *http.Request, node model.FleetNode) (any, error) {
	var hb model.FleetHeartbeatRequest
	if err := decode(r, &hb); err != nil {
		return nil, err
	}
	hb.Version, hb.EngineVersion, hb.OSArch = auditLabel(hb.Version), auditLabel(hb.EngineVersion), auditLabel(hb.OSArch)
	hb.LastError = auditLabel(hb.LastError)
	if hb.AppliedRevision < 0 || hb.ActiveSites < 0 || hb.CPUPercent < 0 || hb.MemoryRSSMB < 0 || hb.QPS < 0 || hb.BlockedPS < 0 {
		return nil, bad("invalid heartbeat metrics")
	}
	reg := &s.fleetBans
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if !s.validFleetStream(r, node.ID) {
		return nil, unauthorized
	}
	// A current revision clears sync_requested in SQLite. Capture the flag
	// before acknowledging it, including syncs requested as the body arrived.
	current, err := s.Store.FleetNode(node.ID)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	updated, err := s.Store.UpdateFleetNodeHeartbeat(node.ID, s.proxy.ClientIP(r), hb, now)
	if err != nil {
		return nil, err
	}
	reg.report(node.ID, hb.DynamicBans, now)
	merged, hash, err := s.refreshFleetBans()
	if err != nil {
		return nil, err
	}
	resp := model.FleetHeartbeatResponse{
		WSSCapable:      true,
		TrafficEnabled:  true,
		DesiredRevision: updated.DesiredRevision,
		SyncRequired:    current.SyncRequested || hb.AppliedRevision != updated.DesiredRevision,
		BansHash:        hash, GlobalBansChanged: hb.KnownBansHash != hash,
	}
	cs := s.pipeline.FleetCrowdSec()
	resp.CrowdSec = &cs
	if hb.Smart != nil {
		resp.Smart, err = s.syncSmart(node.ID, hb.Smart, now)
		if err != nil {
			return nil, err
		}
	}
	resp.RuntimeQueries = s.runtimeQueries(node.ID, hb.RuntimeCapable, hb.CollectionsCapable, now)
	s.recordObservations(updated, hb, now)
	// Never retain a sample for a future revision. Publish the new sample
	// before waking any administrator waiting for a clear acknowledgement.
	if hb.Rooms != nil && resp.SyncRequired {
		hb.Rooms.Sites = nil
	}
	s.recordRoomReport(node.ID, hb, now)
	resp.RoomClears = s.roomClearHeartbeat(node.ID, hb, now)
	if resp.GlobalBansChanged {
		resp.GlobalBans = merged
	}
	return resp, nil
}

// Explicit allowlist in both directions. Console ACLs, credentials, alerts,
// retention, digest schedules and cluster membership belong to the agent.
func fleetSettings(v model.Settings) model.FleetNodeSettings {
	return model.FleetNodeSettings{
		PageTheme: v.PageTheme, BlockPageTitle: v.BlockPageTitle, BlockPageSubtitle: v.BlockPageSubtitle,
		BlockPageHTML: v.BlockPageHTML, HideEngineHeaders: v.HideEngineHeaders,
		RealIPMode: v.RealIPMode, RealIPHeader: v.RealIPHeader, TrustedProxies: v.TrustedProxies,
		MaxConnsPerIP: v.MaxConnsPerIP, SlowHeaderTimeoutSec: v.SlowHeaderTimeoutSec,
		EventAggregateWindowSec: v.EventAggregateWindowSec, AutoTLSOpen: v.AutoTLSOpen,
		ACMEEmail: v.ACMEEmail, ACMEStaging: v.ACMEStaging, ACMEHTTPPort: v.ACMEHTTPPort,
	}
}

func mergeFleetSettings(v *model.Settings, in model.FleetNodeSettings) {
	v.PageTheme, v.BlockPageTitle, v.BlockPageSubtitle = in.PageTheme, in.BlockPageTitle, in.BlockPageSubtitle
	v.BlockPageHTML, v.HideEngineHeaders = in.BlockPageHTML, in.HideEngineHeaders
	v.RealIPMode, v.RealIPHeader, v.TrustedProxies = in.RealIPMode, in.RealIPHeader, slices.Clone(in.TrustedProxies)
	v.MaxConnsPerIP, v.SlowHeaderTimeoutSec = in.MaxConnsPerIP, in.SlowHeaderTimeoutSec
	v.EventAggregateWindowSec, v.AutoTLSOpen = in.EventAggregateWindowSec, in.AutoTLSOpen
	v.ACMEEmail, v.ACMEStaging, v.ACMEHTTPPort = in.ACMEEmail, in.ACMEStaging, in.ACMEHTTPPort
}

func (s *Server) fleetSnapshot(_ *http.Request, node model.FleetNode) (any, error) {
	s.write.Lock()
	defer s.write.Unlock()
	rev, err := s.Store.PolicyRevision()
	if err != nil {
		return nil, err
	}
	p, err := s.loadPolicy()
	if err != nil {
		return nil, err
	}
	cfg, err := s.Store.Settings()
	if err != nil {
		return nil, err
	}
	snap := model.FleetSnapshot{
		NodeID: node.ID, Revision: rev, GeneratedAt: time.Now().UTC(), Settings: fleetSettings(cfg),
		Groups: p.Groups, Patches: p.Patches, Geo: p.Geo, Coraza: p.Coraza, Semantic: p.Semantic,
		// Never export the LAPI key, endpoint or feedback path. Older agents
		// understand the zero config and can still apply all other policy.
		OpenAppSec: p.OpenAppSec, CC: p.CC,
		Sites: []model.Site{}, IPRules: []model.IPRule{},
	}
	owned := map[string]bool{"": true, "*": true}
	for _, site := range p.Sites {
		if site.NodeID == node.ID || site.NodeID == "*" {
			owned[site.ID] = true
			site.NodeID = ""
			snap.Sites = append(snap.Sites, site)
		}
	}
	for _, rule := range p.IPRules {
		if !owned[rule.SiteID] && (rule.ListType != "blacklist" || rule.Source == "smartban") {
			continue
		}
		if !owned[rule.SiteID] || rule.SiteID == "*" {
			rule.SiteID = ""
		}
		snap.IPRules = append(snap.IPRules, rule)
	}
	snap.CustomRules = slices.DeleteFunc(p.CustomRules, func(v model.CustomRule) bool { return !owned[v.SiteID] })
	// Older agents must receive an unchanged rule when none of the
	// exclusions belongs to them, including in the snapshot digest.
	for i, rule := range snap.CustomRules {
		snap.CustomRules[i].ExcludedBindings = slices.DeleteFunc(slices.Clone(rule.ExcludedBindings), func(b model.RuleBinding) bool { return !owned[b.SiteID] })
	}
	snap.CCRules = slices.DeleteFunc(p.CCRules, func(v model.CCRule) bool { return !owned[v.SiteID] })
	snap.Presets = slices.DeleteFunc(p.Presets, func(v model.Preset) bool { return !owned[v.SiteID] })
	snap.Schemas = slices.DeleteFunc(p.Schemas, func(v model.APISchema) bool { return !owned[v.SiteID] })
	snap.SHA256, err = fleet.SnapshotDigest(snap)
	return snap, err
}

func (s *Server) ApplyFleetSnapshot(snap model.FleetSnapshot) error {
	s.write.Lock()
	defer s.write.Unlock()
	if cfg := s.fleetManaged.Load(); cfg != nil && cfg.NodeID != snap.NodeID {
		return errors.New("fleet snapshot node ID mismatch")
	}
	if snap.SHA256 != "" {
		digest, err := fleet.SnapshotDigest(snap)
		if err != nil || digest != snap.SHA256 {
			return errors.New("fleet snapshot SHA-256 mismatch")
		}
	}
	settings, err := s.Store.Settings()
	if err != nil {
		return err
	}
	mergeFleetSettings(&settings, snap.Settings)
	if err := validateSettings(settings); err != nil {
		return err
	}
	acl, err := s.adminPolicy(settings, nil)
	if err != nil {
		return err
	}
	policy := model.Policy{
		Sites: snap.Sites, IPRules: snap.IPRules, Groups: snap.Groups, CustomRules: snap.CustomRules,
		CCRules: snap.CCRules, Presets: snap.Presets, Patches: snap.Patches, Schemas: snap.Schemas,
		Geo: snap.Geo, Coraza: snap.Coraza, Semantic: snap.Semantic,
		// Discard even legacy Hub LAPI credentials. Leave a usable disabled
		// local default if the node later leaves the Fleet.
		CrowdSec:   model.CrowdSecConfig{PollIntervalSec: 10, LAPIURL: "http://127.0.0.1:8081"},
		OpenAppSec: snap.OpenAppSec, CC: snap.CC,
	}
	// ReplaceConfig upserts presets. Reset any formerly global exemption
	// now scoped exclusively to another node so it stays disabled on reload.
	for _, preset := range model.DefaultPresets() {
		if !slices.ContainsFunc(policy.Presets, func(v model.Preset) bool { return v.ID == preset.ID }) {
			policy.Presets = append(policy.Presets, preset)
		}
	}
	if policy.Patches == nil {
		policy.Patches = []model.VirtualPatch{}
	}
	publish, err := s.pipeline.Prepare(policy)
	if err != nil {
		return err
	}
	return s.applySites(policy.Sites, settings, func() error {
		if err := s.Store.ReplaceConfig(policy, settings); err != nil {
			return err
		}
		s.configureServices(settings)
		s.access.Store(acl)
		publish()
		s.fleetApplied.Store(snap.Revision)
		return nil
	})
}

func fleetClip(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	for !utf8.RuneStart(value[limit]) {
		limit--
	}
	return strings.Clone(value[:limit])
}

func (s *Server) fleetEvents(r *http.Request, node model.FleetNode) (any, error) {
	var req model.FleetEventsRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if len(req.Events) > 200 {
		return nil, bad("at most 200 events per batch")
	}
	for _, e := range req.Events {
		e.NodeID, e.NodeName = node.ID, node.Name
		// EnqueueLive assigns missing IDs after distinguishing legacy samples
		// from node-side cumulative counts.
		e.ID = auditLabel(e.ID)
		if e.Timestamp.IsZero() || !time.Unix(0, e.Timestamp.UnixNano()).Equal(e.Timestamp) {
			e.Timestamp = time.Now().UTC()
		}
		e.RepeatCount = min(max(1, e.RepeatCount), 1_000_000)
		e.SiteID, e.SiteName = fleetClip(e.SiteID, 256), fleetClip(e.SiteName, 256)
		e.ClientIP, e.Country, e.Method = fleetClip(e.ClientIP, 64), fleetClip(e.Country, 16), fleetClip(e.Method, 32)
		e.Host, e.URI = fleetClip(e.Host, 512), fleetClip(e.URI, 8192)
		e.Engine, e.AttackType, e.Action = fleetClip(e.Engine, 64), fleetClip(e.AttackType, 256), fleetClip(e.Action, 32)
		e.RuleID, e.RuleMsg = fleetClip(e.RuleID, 256), fleetClip(e.RuleMsg, 2048)
		e.JA3Hash, e.JA4, e.BotFingerprint = fleetClip(e.JA3Hash, 128), fleetClip(e.JA4, 256), fleetClip(e.BotFingerprint, 512)
		e.UserAgent, e.MatchedPayload = fleetClip(e.UserAgent, 2048), fleetClip(e.MatchedPayload, 4096)
		e.RequestBody, e.RawRequest = fleetClip(e.RequestBody, 16<<10), fleetClip(e.RawRequest, 40<<10)
		headers, budget := make(map[string]string), 8192
		for key, value := range e.Headers {
			if len(key) > 512 || len(headers) >= 96 {
				continue
			}
			value = fleetClip(value, 2048)
			if size := len(key) + len(value) + 4; size <= budget {
				headers[key] = value
				budget -= size
			}
		}
		e.Headers = headers
		e.MaskOriginHeader()
		s.Telemetry.Publish(e)
	}
	return map[string]int{"accepted": len(req.Events)}, nil
}
