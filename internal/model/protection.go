package model

import "slices"

type MaintenanceConfig struct {
	Title         string   `json:"title"`
	Subtitle      string   `json:"subtitle"`
	EstimatedTime string   `json:"estimated_time"`
	AllowIPs      []string `json:"allow_ips"`
}

func DefaultMaintenance() MaintenanceConfig {
	return MaintenanceConfig{
		Title: "站点正在升级维护中", Subtitle: "我们正在进行例行系统维护与安全升级，请稍后再试。",
		EstimatedTime: "预计 30 分钟内恢复", AllowIPs: []string{"127.0.0.1"},
	}
}

func ValidSiteMode(mode string) bool {
	switch mode {
	case "protect", "observe", "maintenance", "bypass":
		return true
	}
	return false
}

type Upstream struct {
	Unreported bool    `json:"unreported,omitempty"`
	Backup     bool    `json:"backup,omitempty"`
	URL        string  `json:"url"`
	Weight     int     `json:"weight"`
	Healthy    bool    `json:"healthy"`
	LatencyMS  float64 `json:"latency_ms"`
	LastError  string  `json:"last_error"`
}

type HealthCheckConfig struct {
	Enabled     bool   `json:"enabled"`
	Path        string `json:"path"`
	IntervalSec int    `json:"interval_sec"`
	TimeoutSec  int    `json:"timeout_sec"`
}

type CRSOverride struct {
	BodyLimitKiB     int      `json:"body_limit_kib,omitempty"`
	NonFileLimitKiB  int      `json:"non_file_limit_kib,omitempty"`
	Enabled          bool     `json:"enabled"`
	ParanoiaLevel    int      `json:"paranoia_level"`
	AnomalyThreshold int      `json:"anomaly_threshold"`
	DisabledGroups   []string `json:"disabled_groups"`
}

type GeoRuleConfig struct {
	Enabled   bool     `json:"enabled"`
	Mode      string   `json:"mode"`
	Countries []string `json:"countries"`
	Action    string   `json:"action"`
}

type BotChallengeConfig struct {
	Enabled    bool   `json:"enabled"`
	Mode       string `json:"mode"`
	Difficulty int    `json:"difficulty"`
	TTLSec     int    `json:"ttl_sec"`
	AlwaysOn   bool   `json:"always_on"`
}

func (b BotChallengeConfig) SiteWide() bool {
	return b.Enabled && b.AlwaysOn
}

func (b BotChallengeConfig) Valid() bool {
	return (b.Mode == "pow" || b.Mode == "captcha") &&
		b.Difficulty >= 12 && b.Difficulty <= 22 && b.TTLSec >= 1 && b.TTLSec <= 1<<31-1
}

const defaultDLPMaxBodyKB = 2048

type DLPConfig struct {
	Enabled          bool     `json:"enabled"`
	StrictMode       bool     `json:"strict_mode"`
	MaxBodyKB        int      `json:"max_body_kb"`
	Action           string   `json:"action"`
	ErrorsOnly       bool     `json:"errors_only"`
	ExcludePaths     []string `json:"exclude_paths"`
	DetectPhone      bool     `json:"detect_phone"`
	DetectIDCard     bool     `json:"detect_id_card"`
	DetectBankCard   bool     `json:"detect_bank_card"`
	DetectEmail      bool     `json:"detect_email"`
	DetectSecrets    bool     `json:"detect_secrets"`
	DetectStackTrace bool     `json:"detect_stack_trace"`
}

type DLPStats struct {
	Inspected       uint64 `json:"inspected"`
	Masked          uint64 `json:"masked"`
	Blocked         uint64 `json:"blocked"`
	Truncated       uint64 `json:"truncated"`
	SkippedEncoding uint64 `json:"skipped_encoding"`
	StrictBlocked   uint64 `json:"strict_blocked"`
}

// AIBotPolicies is a value so partial site edits never mutate the live snapshot.
type AIBotPolicies struct {
	Search   string `json:"search"`
	Training string `json:"training"`
	User     string `json:"user"`
	Other    string `json:"other"`
}

func DefaultAIBotPolicies() AIBotPolicies {
	return AIBotPolicies{Search: "allow", Training: "block", User: "allow", Other: "challenge"}
}

// Legacy sites keep their explicit uniform policy until an operator changes it.
func (v VibeGuardConfig) BotPolicies() AIBotPolicies {
	p := v.AIBotPolicies
	defaults := DefaultAIBotPolicies()
	if action := v.AIBotPolicy; action != "" {
		if action == "off" {
			action = "allow"
		}
		defaults = AIBotPolicies{Search: action, Training: action, User: action, Other: action}
	}
	if p.Search == "" {
		p.Search = defaults.Search
	}
	if p.Training == "" {
		p.Training = defaults.Training
	}
	if p.User == "" {
		p.User = defaults.User
	}
	if p.Other == "" {
		p.Other = defaults.Other
	}
	return p
}

type VibeGuardConfig struct {
	VerifyBotIP            bool          `json:"verify_bot_ip"`
	Enabled                bool          `json:"enabled"`
	BlockDebugEndpoints    bool          `json:"block_debug_endpoints"`
	BlockSourceMaps        bool          `json:"block_source_maps"`
	BlockGraphQLIntrospect bool          `json:"block_graphql_introspect"`
	AIBotPolicy            string        `json:"ai_bot_policy"` // legacy clients and nodes
	AIBotPolicies          AIBotPolicies `json:"ai_bot_policies"`
	AdaptiveBan            bool          `json:"adaptive_ban"`
	AdaptiveThreshold      int           `json:"adaptive_threshold"`
	AdaptiveWindowSec      int           `json:"adaptive_window_sec"`
	AdaptiveBanSec         int           `json:"adaptive_ban_sec"`
}

func DefaultVibeGuard() VibeGuardConfig {
	return VibeGuardConfig{
		BlockDebugEndpoints:    true,
		BlockSourceMaps:        true,
		BlockGraphQLIntrospect: true,
		AIBotPolicy:            "challenge",
		AIBotPolicies:          DefaultAIBotPolicies(),
		AdaptiveBan:            true,
		AdaptiveThreshold:      5,
		AdaptiveWindowSec:      300,
		AdaptiveBanSec:         900,
	}
}

func (v VibeGuardConfig) Valid() bool {
	if v.AIBotPolicy != "off" && v.AIBotPolicy != "block" && v.AIBotPolicy != "challenge" {
		return false
	}
	p := v.BotPolicies()
	for _, a := range [...]string{p.Search, p.Training, p.User, p.Other} {
		if a != "allow" && a != "challenge" && a != "block" {
			return false
		}
	}
	return v.AdaptiveThreshold >= 2 && v.AdaptiveThreshold <= 100 &&
		v.AdaptiveWindowSec >= 10 && v.AdaptiveWindowSec <= 3600 &&
		v.AdaptiveBanSec >= 30 && v.AdaptiveBanSec <= 86400
}

func DefaultGeo() GeoRuleConfig {
	return GeoRuleConfig{Mode: "blacklist", Countries: []string{}, Action: "block"}
}

func DefaultDLP() DLPConfig {
	return DLPConfig{
		Action: "mask", MaxBodyKB: defaultDLPMaxBodyKB, ExcludePaths: []string{},
		DetectPhone: true, DetectIDCard: true, DetectBankCard: true, DetectSecrets: true, DetectStackTrace: true,
	}
}

const (
	PageThemeSafeLine = "safeline"
	PageThemeLinear   = "linear"
)

func NormalizeSettings(s *Settings) {
	if s.DigestSchedule == "" {
		s.DigestSchedule = "daily"
		if s.DigestHour == 0 {
			s.DigestHour = 9
		}
	}
	c := &s.Cluster
	if c.RedisAddr == "" {
		c.RedisAddr = "127.0.0.1:6379"
	}
	if c.NodeID == "" {
		c.NodeID = "node-1"
	}
	if c.SyncIntervalSec == 0 {
		c.SyncIntervalSec = 5
	}
	c.RedisPasswordSet = c.RedisPassword != ""
	c.TLSClientKeySet = c.TLSClientKey != ""
	if s.AlertOnCertExpiry == nil {
		s.AlertOnCertExpiry = new(true)
	}
	if s.AlertBurstThreshold <= 0 {
		s.AlertBurstThreshold = 1
	}
	if s.AlertBurstWindowSec <= 0 {
		s.AlertBurstWindowSec = 60
	}
	if s.AlertAttackTypes == nil {
		s.AlertAttackTypes = []string{}
	}
	s.PrometheusTokenSet = s.PrometheusToken != ""
	if s.AdminAllowIPs == nil {
		s.AdminAllowIPs = []string{}
	}
	if s.SlowHeaderTimeoutSec == 0 {
		s.SlowHeaderTimeoutSec = 10
	}
	if s.CertExpiryAlertDays == 0 {
		s.CertExpiryAlertDays = 14
	}
	if s.EventAggregateWindowSec == 0 {
		s.EventAggregateWindowSec = 10
	}
	if s.PageTheme == "" {
		s.PageTheme = PageThemeSafeLine
	}
	if s.RealIPMode == "" {
		s.RealIPMode = "direct"
	}
	if s.RealIPHeader == "" {
		s.RealIPHeader = "X-Forwarded-For"
	}
	if s.TrustedProxies == nil {
		s.TrustedProxies = []string{"127.0.0.1/32", "::1/128"}
	}
}

// NormalizeSite upgrades older documents and detaches mutable policy slices.
// Live health is owned by the proxy, never by an API client or a backup.
func NormalizeSite(s *Site) {
	s.BotMonitor = s.BotMonitor.Normalized()
	s.Traps = s.Traps.Normalized()
	s.ListenAddresses = canonicalAddresses(s.ListenAddresses)
	s.ImportReview = slices.Clone(s.ImportReview)
	normalizeGateway(s)
	m, defaults := &s.Maintenance, DefaultMaintenance()
	if m.Title == "" {
		m.Title = defaults.Title
	}
	if m.Subtitle == "" {
		m.Subtitle = defaults.Subtitle
	}
	if m.EstimatedTime == "" {
		m.EstimatedTime = defaults.EstimatedTime
	}
	if m.AllowIPs == nil {
		m.AllowIPs = defaults.AllowIPs
	} else {
		// An explicit empty list closes the site to every client, including loopback.
		m.AllowIPs = slices.Clone(m.AllowIPs)
	}
	if len(s.Upstreams) == 0 && s.Upstream != "" {
		s.Upstreams = []Upstream{{URL: s.Upstream}}
	}
	s.Web = s.Web.Clone()
	s.Stream = s.Stream.Clone()
	if s.Stream != nil {
		s.Mode = "bypass"
		s.Engines = Engines{}
		if len(s.Domains) == 0 {
			s.Domains = []string{"*"}
		}
	}
	s.Routes = slices.Clone(s.Routes)
	s.SemanticEditors = slices.Clone(s.SemanticEditors)
	for i := range s.Routes {
		r := &s.Routes[i]
		r.Upstreams = normalizeUpstreams(r.Upstreams)
		r.Indexes = slices.Clone(r.Indexes)
		r.TryFiles = slices.Clone(r.TryFiles)
		r.When = slices.Clone(r.When)
		r.Policy = r.Policy.Clone()
		if r.App != nil {
			r.App = new(*r.App)
			r.App.Params = slices.Clone(r.App.Params)
		}
		if r.Redirect != nil {
			r.Redirect = new(*r.Redirect)
		}
	}
	s.Upstreams = normalizeUpstreams(s.Upstreams)
	if len(s.Upstreams) > 0 {
		s.Upstream = s.Upstreams[0].URL
	}
	if s.LBStrategy == "" {
		s.LBStrategy = "round_robin"
	}
	c := &s.HealthCheck
	if c.Path == "" {
		c.Path = "/"
	}
	if c.IntervalSec == 0 {
		c.IntervalSec = 15
	}
	if c.TimeoutSec == 0 {
		c.TimeoutSec = 3
	}
	crs := &s.CRSOverride
	if crs.ParanoiaLevel == 0 {
		crs.ParanoiaLevel = 1
	}
	if crs.AnomalyThreshold == 0 {
		crs.AnomalyThreshold = 5
	}
	crs.DisabledGroups = append([]string{}, crs.DisabledGroups...)
	if s.Geo.Mode == "" {
		s.Geo.Mode = "blacklist"
	}
	if s.Geo.Action == "" {
		s.Geo.Action = "block"
	}
	s.Geo.Countries = append([]string{}, s.Geo.Countries...)
	// Older documents coupled admission to the site switch. Resolve it before
	// applying partial edits so later site changes cannot toggle admission.
	if s.WaitingRoom != (WaitingRoomConfig{}) && s.WaitingRoom.RequireChallenge == nil {
		s.WaitingRoom.RequireChallenge = new(s.BotChallenge.Enabled)
	}
	b := &s.BotChallenge
	if b.Mode == "" {
		b.Mode = "pow"
	}
	if b.Difficulty == 0 {
		b.Difficulty = 16
	}
	if b.TTLSec == 0 {
		b.TTLSec = 1800
	}
	if s.DLP.Action == "" && !s.DLP.Enabled && !s.DLP.ErrorsOnly && len(s.DLP.ExcludePaths) == 0 &&
		!s.DLP.DetectPhone && !s.DLP.DetectIDCard && !s.DLP.DetectBankCard && !s.DLP.DetectEmail && !s.DLP.DetectSecrets && !s.DLP.DetectStackTrace {
		defaults := DefaultDLP()
		defaults.StrictMode, defaults.MaxBodyKB = s.DLP.StrictMode, s.DLP.MaxBodyKB
		s.DLP = defaults
	}
	if s.DLP.MaxBodyKB == 0 {
		s.DLP.MaxBodyKB = defaultDLPMaxBodyKB
	}
	if s.DLP.Action == "" {
		s.DLP.Action = "mask"
	}
	s.DLP.ExcludePaths = append([]string{}, s.DLP.ExcludePaths...)
	if s.VibeGuard == (VibeGuardConfig{}) {
		s.VibeGuard = DefaultVibeGuard()
	}
	s.VibeGuard.AIBotPolicies = s.VibeGuard.BotPolicies()
	if s.VibeGuard.AIBotPolicy == "" {
		s.VibeGuard.AIBotPolicy = "challenge"
	}
	if s.VibeGuard.AdaptiveThreshold == 0 {
		s.VibeGuard.AdaptiveThreshold = 5
	}
	if s.VibeGuard.AdaptiveWindowSec == 0 {
		s.VibeGuard.AdaptiveWindowSec = 300
	}
	if s.VibeGuard.AdaptiveBanSec == 0 {
		s.VibeGuard.AdaptiveBanSec = 900
	}
}
