// Package model contains the shared control plane wire types and policy snapshots.
package model

import (
	"time"

	"github.com/google/uuid"
)

// Version is reported by both the management console and fleet agents.
const Version = "1.6.16"

func NewID(prefix string) string { return prefix + "-" + uuid.NewString() }

type User struct {
	MustChangePassword bool   `json:"must_change_password,omitempty"`
	TOTPSecret         string `json:"-"`
	TOTPEnabled        bool   `json:"-"`
	Username           string `json:"username"`
	Role               string `json:"role"`
	PasswordHash       string `json:"-"`
}

type Login struct {
	TOTPCode string `json:"totp_code,omitempty"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type LoginResult struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
	User      User      `json:"user"`
}

type PasswordChange struct {
	OldPassword string `json:"old_password"`
	NewPassword string `json:"new_password"`
}

type Engines struct {
	Coraza     bool `json:"coraza"`
	Semantic   bool `json:"semantic"`
	CrowdSec   bool `json:"crowdsec"`
	OpenAppSec bool `json:"openappsec"`
	CC         bool `json:"cc"`
}

type SemanticConfig struct {
	Enabled        bool   `json:"enabled"`
	Mode           string `json:"mode"` // "block" or "observe"
	SQLi           bool   `json:"sqli"`
	XSS            bool   `json:"xss"`
	CmdI           bool   `json:"cmdi"`
	VerifyCorazaFP bool   `json:"verify_coraza_fp"`
	Threshold      int    `json:"threshold"` // 1..100
}

func DefaultSemanticConfig() SemanticConfig {
	return SemanticConfig{
		Enabled:        true,
		Mode:           "block",
		SQLi:           true,
		XSS:            true,
		CmdI:           true,
		VerifyCorazaFP: true,
		Threshold:      60,
	}
}

type WaitingRoomConfig struct {
	Enabled          bool   `json:"enabled"`
	RequireChallenge *bool  `json:"require_challenge,omitempty"`
	MaxConcurrent    int    `json:"max_concurrent"`
	SessionTTLSec    int    `json:"session_ttl_sec"`
	QueueTimeoutSec  int    `json:"queue_timeout_sec"`
	PathPattern      string `json:"path_pattern"`
	ExcludeRoutes    string `json:"exclude_routes,omitempty"`
	CustomTitle      string `json:"custom_title"`
	CustomSubtitle   string `json:"custom_subtitle"`
}

func DefaultWaitingRoom() WaitingRoomConfig {
	return WaitingRoomConfig{RequireChallenge: new(false), MaxConcurrent: 100, SessionTTLSec: 300, QueueTimeoutSec: 120, PathPattern: "/",
		CustomTitle: "当前访问人数较多，正在为您排队", CustomSubtitle: "墨关 MoGate 智能等候室保护中，请勿关闭页面"}
}

type WaitingRoomStats struct {
	SiteID         string     `json:"site_id"`
	Enabled        bool       `json:"enabled"`
	MaxConcurrent  int        `json:"max_concurrent"`
	ActiveUsers    int        `json:"active_users"`
	OnlineUsers    *int       `json:"online_users,omitempty"`
	QueuedUsers    int        `json:"queued_users"`
	AvgWaitSec     float64    `json:"avg_wait_sec"`
	Promoted       uint64     `json:"promoted,omitempty"`
	State          string     `json:"state,omitempty"`
	SampledAt      *time.Time `json:"sampled_at,omitempty"`
	ReportingNodes int        `json:"reporting_nodes,omitempty"`
	TotalNodes     int        `json:"total_nodes,omitempty"`
}

// FleetRoomReport is a point-in-time snapshot. An omitted site is never
// evidence of an empty room. A nil report indicates a legacy agent.
type FleetRoomReport struct {
	Sites []WaitingRoomStats `json:"sites,omitempty"`
}

type DynamicEncryptConfig struct {
	Enabled      bool     `json:"enabled"`
	EncryptHTML  bool     `json:"encrypt_html"`
	EncryptJS    bool     `json:"encrypt_js"`
	AntiDebug    bool     `json:"anti_debug"`
	ExcludePaths []string `json:"exclude_paths"`
}

func DefaultDynamicEncrypt() DynamicEncryptConfig {
	return DynamicEncryptConfig{EncryptHTML: true, ExcludePaths: []string{"/api/", "/static/"}}
}

type Site struct {
	MergedPlain      bool                  `json:"-"` // Runtime only. HTTPS-scoped editor exceptions must not follow the HTTP view.
	ImportReview     []string              `json:"import_review,omitempty"`
	Web              *WebConfig            `json:"web,omitempty"`
	Stream           *StreamConfig         `json:"stream,omitempty"`
	Routes           []PathRoute           `json:"routes,omitempty"`
	SemanticEditors  []SemanticEditor      `json:"semantic_editors,omitempty"`
	NodeID           string                `json:"node_id,omitempty"` // Empty for local only, "*" for all nodes, or a managed node ID.
	ForceHTTPS       bool                  `json:"force_https"`
	HTTPSPort        int                   `json:"https_port"`
	HTTP3Enabled     bool                  `json:"http3_enabled"`
	WSGRPCInspect    bool                  `json:"ws_grpc_inspect"`
	AuthGate         AuthGateConfig        `json:"auth_gate"`
	Hotlink          HotlinkConfig         `json:"hotlink"`
	SecurityHeaders  SecurityHeadersConfig `json:"security_headers"`
	UploadGuard      UploadGuardConfig     `json:"upload_guard"`
	CertExpiringSoon bool                  `json:"cert_expiring_soon"`
	Upstreams        []Upstream            `json:"upstreams"`
	LBStrategy       string                `json:"lb_strategy"`
	HealthCheck      HealthCheckConfig     `json:"health_check"`
	CRSOverride      CRSOverride           `json:"crs_override"`
	Geo              GeoRuleConfig         `json:"geo"`
	BotMonitor       BotMonitorConfig      `json:"bot_monitor"`
	BotChallenge     BotChallengeConfig    `json:"bot_challenge"`
	DLP              DLPConfig             `json:"dlp"`
	SmartBan         bool                  `json:"smart_ban,omitempty"`
	VibeGuard        VibeGuardConfig       `json:"vibe_guard"`
	Traps            TrapConfig            `json:"traps"`
	Maintenance      MaintenanceConfig     `json:"maintenance"`
	AutoTLS          bool                  `json:"auto_tls"`
	CertStatus       string                `json:"cert_status"`
	CertIssuer       string                `json:"cert_issuer"`
	CertExpiresAt    string                `json:"cert_expires_at"`
	WaitingRoom      WaitingRoomConfig     `json:"waiting_room"`
	DynamicEncrypt   DynamicEncryptConfig  `json:"dynamic_encrypt"`
	WaitingRoomStats WaitingRoomStats      `json:"waiting_room_stats"`
	ID               string                `json:"id"`
	Name             string                `json:"name"`
	Domains          []string              `json:"domains"`
	ListenPort       int                   `json:"listen_port"`
	ListenAddresses  []string              `json:"listen_addresses,omitempty"`
	Upstream         string                `json:"upstream"`
	TLSEnabled       bool                  `json:"tls_enabled"`
	CertPEM          string                `json:"cert_pem"`
	KeyPEM           string                `json:"key_pem"`
	KeyPEMSet        bool                  `json:"key_pem_set,omitempty"`
	Mode             string                `json:"mode"`
	Engines          Engines               `json:"engines"`
	Enabled          bool                  `json:"enabled"`
	Requests24h      int64                 `json:"requests_24h"`
	Blocked24h       int64                 `json:"blocked_24h"`
	CreatedAt        time.Time             `json:"created_at"`
	UpdatedAt        time.Time             `json:"updated_at"`
}

type ModeChange struct {
	Mode        string             `json:"mode"`
	Engines     *Engines           `json:"engines"`
	Maintenance *MaintenanceConfig `json:"maintenance"`
}

type AttackSummary struct {
	NodeID         string    `json:"node_id,omitempty"`
	NodeName       string    `json:"node_name,omitempty"`
	RepeatCount    int       `json:"repeat_count"`
	JA3Hash        string    `json:"ja3_hash"`
	JA4            string    `json:"ja4"`
	BotFingerprint string    `json:"bot_fingerprint"`
	ID             string    `json:"id"`
	Timestamp      time.Time `json:"timestamp"`
	SiteID         string    `json:"site_id"`
	SiteName       string    `json:"site_name"`
	ClientIP       string    `json:"client_ip"`
	Country        string    `json:"country"`
	Method         string    `json:"method"`
	Host           string    `json:"host"`
	URI            string    `json:"uri"`
	Engine         string    `json:"engine"`
	AttackType     string    `json:"attack_type"`
	RuleID         string    `json:"rule_id"`
	RuleMsg        string    `json:"rule_msg"`
	MLScore        float64   `json:"ml_score"`
	Action         string    `json:"action"`
	StatusCode     int       `json:"status_code"`
	LatencyMS      float64   `json:"latency_ms"`
}

type EventPage struct {
	Watermark int64         `json:"watermark"`
	Items     []AttackEvent `json:"items"`
	Total     int64         `json:"total"`
	Page      int           `json:"page"`
	PageSize  int           `json:"page_size"`
}

type WhitelistRequest struct {
	Scope string `json:"scope"`
	Note  string `json:"note"`
}

type BanRequest struct {
	ConfirmPermanent bool   `json:"confirm_permanent,omitempty"`
	DurationSeconds  int    `json:"duration_seconds"`
	Reason           string `json:"reason"`
}

type IPRule struct {
	SiteID          string     `json:"site_id"`
	ID              string     `json:"id"`
	IPCIDR          string     `json:"ip_cidr"`
	ListType        string     `json:"list_type"`
	DurationSeconds int        `json:"duration_seconds"`
	Reason          string     `json:"reason"`
	Source          string     `json:"source"`
	CreatedAt       time.Time  `json:"created_at"`
	ExpiresAt       *time.Time `json:"expires_at"`
}

type CorazaGroup struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	CRSFile   string `json:"crs_file"`
	Enabled   bool   `json:"enabled"`
	RuleCount int    `json:"rule_count"`
	Hits24h   int64  `json:"hits_24h"`
}

type Condition struct {
	Field    string `json:"field"`
	Operator string `json:"operator"`
	Key      string `json:"key"`
	Value    string `json:"value"`
}

type RuleBinding struct {
	SiteID string `json:"site_id"`
	Domain string `json:"domain"`
}

type CustomRule struct {
	ExcludedBindings []RuleBinding `json:"excluded_bindings,omitempty"`
	ID               string        `json:"id"`
	Name             string        `json:"name"`
	Enabled          bool          `json:"enabled"`
	Priority         int           `json:"priority"`
	SiteID           string        `json:"site_id"`
	Logic            string        `json:"logic"`
	Conditions       []Condition   `json:"conditions"`
	Action           string        `json:"action"`
	StatusCode       int           `json:"status_code"`
	GeneratedSecLang string        `json:"generated_seclang"`
}

type CCRule struct {
	ID            string `json:"id"`
	KeyType       string `json:"key_type"`
	KeyName       string `json:"key_name"`
	Name          string `json:"name"`
	Enabled       bool   `json:"enabled"`
	SiteID        string `json:"site_id"`
	PathPattern   string `json:"path_pattern"`
	WindowSeconds int    `json:"window_seconds"`
	MaxRequests   int    `json:"max_requests"`
	Action        string `json:"action"`
	BanSeconds    int    `json:"ban_seconds"`
}

type CorazaConfig struct {
	Enabled          bool `json:"enabled"`
	ParanoiaLevel    int  `json:"paranoia_level"`
	AnomalyThreshold int  `json:"anomaly_threshold"`
}

type CCConfig struct {
	Enabled bool `json:"enabled"`
}

type CrowdSecConfig struct {
	Enabled            bool   `json:"enabled"`
	LAPIURL            string `json:"lapi_url"`
	APIKey             string `json:"api_key"`
	PollIntervalSec    int    `json:"poll_interval_sec"`
	LogFeedbackEnabled bool   `json:"log_feedback_enabled"`
	LogFilePath        string `json:"log_file_path"`
}

type Decision struct {
	ID        string    `json:"id"`
	Value     string    `json:"value"`
	Type      string    `json:"type"`
	Origin    string    `json:"origin"`
	Scenario  string    `json:"scenario"`
	Duration  string    `json:"duration"`
	CreatedAt time.Time `json:"created_at"`
}

type OpenAppSecConfig struct {
	Enabled             bool    `json:"enabled"`
	Mode                string  `json:"mode"`
	ConfidenceThreshold float64 `json:"confidence_threshold"`
	AgentURL            string  `json:"agent_url"`
	LogIngestPath       string  `json:"log_ingest_path"`
	AgentToken          string  `json:"agent_token,omitempty"`
	TokenConfigured     bool    `json:"token_configured"`
	ModelTier           string  `json:"model_tier"`
}

// UpdateToken treats an empty form field as unchanged. The tier describes
// provisioning intent, not a report of which model the agent has loaded.
func (c *OpenAppSecConfig) UpdateToken(token string, clear bool) {
	if clear {
		c.AgentToken = ""
	} else if token != "" {
		c.AgentToken = token
	}
	c.TokenConfigured = c.AgentToken != ""
	c.ModelTier = "basic"
	if c.TokenConfigured {
		c.ModelTier = "advanced"
	}
}

type TestRequest struct {
	SiteID  string   `json:"site_id"`
	Vectors []string `json:"vectors"`
}

type TestResult struct {
	Vector     string  `json:"vector"`
	Payload    string  `json:"payload"`
	StatusCode int     `json:"status_code"`
	Blocked    bool    `json:"blocked"`
	Engine     string  `json:"engine"`
	RuleID     string  `json:"rule_id"`
	LatencyMS  float64 `json:"latency_ms"`
}

type SystemSettings = Settings

type ClusterConfig struct {
	Enabled               bool   `json:"enabled"`
	RedisAddr             string `json:"redis_addr"`
	RedisPassword         string `json:"redis_password,omitempty"`
	RedisPasswordSet      bool   `json:"redis_password_set"`
	RedisDB               int    `json:"redis_db"`
	TLSEnabled            bool   `json:"tls_enabled"`
	TLSCACert             string `json:"tls_ca_cert,omitempty"`
	TLSClientCert         string `json:"tls_client_cert,omitempty"`
	TLSClientKey          string `json:"tls_client_key,omitempty"`
	TLSClientKeySet       bool   `json:"tls_client_key_set"`
	TLSServerName         string `json:"tls_server_name,omitempty"`
	TLSInsecureSkipVerify bool   `json:"tls_insecure_skip_verify"`
	NodeID                string `json:"node_id"`
	SyncIntervalSec       int    `json:"sync_interval_sec"`
	DistributedCC         bool   `json:"distributed_cc"`
}

type Settings struct {
	PrometheusEnabled       bool          `json:"prometheus_enabled"`
	PrometheusToken         string        `json:"prometheus_token"`
	PrometheusTokenSet      bool          `json:"prometheus_token_set"`
	DigestEnabled           bool          `json:"digest_enabled"`
	DigestSchedule          string        `json:"digest_schedule"`
	DigestHour              int           `json:"digest_hour"`
	Cluster                 ClusterConfig `json:"cluster"`
	AdminAllowIPs           []string      `json:"admin_allow_ips"`
	MaxConnsPerIP           int           `json:"max_conns_per_ip"`
	SlowHeaderTimeoutSec    int           `json:"slow_header_timeout_sec"`
	CertExpiryAlertDays     int           `json:"cert_expiry_alert_days"`
	EventAggregateWindowSec int           `json:"event_aggregate_window_sec"`
	RealIPMode              string        `json:"real_ip_mode"`
	RealIPHeader            string        `json:"real_ip_header"`
	TrustedProxies          []string      `json:"trusted_proxies"`
	AutoTLSOpen             bool          `json:"auto_tls_open"`
	ACMEEmail               string        `json:"acme_email"`
	ACMEStaging             bool          `json:"acme_staging"`
	ACMEHTTPPort            int           `json:"acme_http_port"`
	AlertOnAttack           bool          `json:"alert_on_attack"`
	AlertOnVibeBan          bool          `json:"alert_on_vibe_ban"`
	AlertOnCertExpiry       *bool         `json:"alert_on_cert_expiry,omitempty"`
	AlertBurstThreshold     int           `json:"alert_burst_threshold"`
	AlertBurstWindowSec     int           `json:"alert_burst_window_sec"`
	AlertAttackTypes        []string      `json:"alert_attack_types"`
	AlertMinIntervalSec     int           `json:"alert_min_interval_sec"`
	HideEngineHeaders       bool          `json:"hide_engine_headers"`
	PageTheme               string        `json:"page_theme"`
	BlockPageTitle          string        `json:"block_page_title"`
	BlockPageSubtitle       string        `json:"block_page_subtitle"`
	BlockPageHTML           string        `json:"block_page_html"`
	LogRetentionDays        int           `json:"log_retention_days"`
	AlertWebhookURL         string        `json:"alert_webhook_url"`
	AlertWebhookType        string        `json:"alert_webhook_type"`
	AlertEnabled            bool          `json:"alert_enabled"`
}

type Health struct {
	CPUPercent    float64 `json:"cpu_percent"`
	MemTotalMB    float64 `json:"mem_total_mb"`
	MemUsedMB     float64 `json:"mem_used_mb"`
	ProcessRSSMB  float64 `json:"process_rss_mb"`
	Goroutines    int     `json:"goroutines"`
	UptimeSeconds int64   `json:"uptime_seconds"`
	SQLiteSizeMB  float64 `json:"sqlite_size_mb"`
	Version       string  `json:"version"`
}

type MetricsTick struct {
	QPS         float64   `json:"qps"`
	BlockedPS   float64   `json:"blocked_ps"`
	CPUPercent  float64   `json:"cpu_percent"`
	MemoryRSSMB float64   `json:"memory_rss_mb"`
	Timestamp   time.Time `json:"timestamp"`
}

type KPI struct {
	MinuteQPS       float64   `json:"minute_qps"`
	PeakMinuteQPS   float64   `json:"peak_minute_qps"`
	MinuteAt        time.Time `json:"minute_at"`
	TotalRequests   int64     `json:"total_requests"`
	BlockedRequests int64     `json:"blocked_requests"`
	UniqueAttackIPs int64     `json:"unique_attack_ips"`
	ActiveBans      int64     `json:"active_bans"`
	QPS             float64   `json:"qps"`
	BlockRate       float64   `json:"block_rate"`
	AvgLatencyMS    float64   `json:"avg_latency_ms"`
}

type Bucket struct {
	Timestamp time.Time `json:"timestamp"`
	Requests  int64     `json:"requests"`
	Blocked   int64     `json:"blocked"`
}

type AttackCount struct {
	Type  string `json:"type"`
	Count int64  `json:"count"`
}

type EngineCount struct {
	Engine string `json:"engine"`
	Label  string `json:"label"`
	Count  int64  `json:"count"`
}

type TopIP struct {
	IP       string    `json:"ip"`
	Country  string    `json:"country"`
	City     string    `json:"city"`
	Count    int64     `json:"count"`
	LastSeen time.Time `json:"last_seen"`
	Banned   bool      `json:"banned"`
}

type TopPath struct {
	SiteID   string `json:"site_id"`
	SiteName string `json:"site_name"`
	Path     string `json:"path"`
	Count    int64  `json:"count"`
}

type Geo struct {
	Code  string `json:"code"`
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

type Overview struct {
	Timing          *TimingSummary `json:"timing,omitempty"`
	ExcludedIPHits  int64          `json:"excluded_ip_hits"`
	TrafficState    string         `json:"traffic_state,omitempty"`
	KPI             KPI            `json:"kpi"`
	Timeline        []Bucket       `json:"timeline"`
	AttackTypes     []AttackCount  `json:"attack_types"`
	EngineBreakdown []EngineCount  `json:"engine_breakdown"`
	TopIPs          []TopIP        `json:"top_ips"`
	TopPaths        []TopPath      `json:"top_paths"`
	GeoDistribution []Geo          `json:"geo_distribution"`
}

type AttackEvent struct {
	NodeID         string            `json:"node_id,omitempty"`
	NodeName       string            `json:"node_name,omitempty"`
	SelfTest       bool              `json:"-"` // Preserve each local self-test vector as its own sample.
	RepeatCount    int               `json:"repeat_count"`
	JA3Hash        string            `json:"ja3_hash"`
	JA4            string            `json:"ja4"`
	BotFingerprint string            `json:"bot_fingerprint"`
	ID             string            `json:"id"`
	Timestamp      time.Time         `json:"timestamp"`
	SiteID         string            `json:"site_id"`
	SiteName       string            `json:"site_name"`
	ClientIP       string            `json:"client_ip"`
	Country        string            `json:"country"`
	Method         string            `json:"method"`
	Host           string            `json:"host"`
	URI            string            `json:"uri"`
	Engine         string            `json:"engine"`
	AttackType     string            `json:"attack_type"`
	RuleID         string            `json:"rule_id"`
	RuleMsg        string            `json:"rule_msg"`
	MLScore        float64           `json:"ml_score"`
	Action         string            `json:"action"`
	StatusCode     int               `json:"status_code"`
	LatencyMS      float64           `json:"latency_ms"`
	UserAgent      string            `json:"user_agent"`
	MatchedPayload string            `json:"matched_payload"`
	Headers        map[string]string `json:"headers"`
	RequestBody    string            `json:"request_body"`
	RawRequest     string            `json:"raw_request"`
}

func (e AttackEvent) Summary() AttackSummary {
	return AttackSummary{ID: e.ID, RepeatCount: max(1, e.RepeatCount), JA3Hash: e.JA3Hash, JA4: e.JA4, BotFingerprint: e.BotFingerprint,
		NodeID: e.NodeID, NodeName: e.NodeName,
		Timestamp:  e.Timestamp,
		SiteID:     e.SiteID,
		SiteName:   e.SiteName,
		ClientIP:   e.ClientIP,
		Country:    e.Country,
		Method:     e.Method,
		Host:       e.Host,
		URI:        e.URI,
		Engine:     e.Engine,
		AttackType: e.AttackType,
		RuleID:     e.RuleID,
		RuleMsg:    e.RuleMsg,
		MLScore:    e.MLScore,
		Action:     e.Action,
		StatusCode: e.StatusCode,
		LatencyMS:  e.LatencyMS}
}

type EventFilter struct {
	After, Through                                    int64
	Country, Method, RuleID, Path, JA3, JA4, ID       string
	Status                                            int
	MinLatency                                        float64
	Ascending                                         bool
	Page, PageSize                                    int
	Engine, AttackType, Action, IP, SiteID, NodeID, Q string
	Start, End                                        time.Time
}
type Policy struct {
	// Used only to scope an emergency override of globally disabled engines.
	EmergencySites []string
	Presets        []Preset
	Patches        []VirtualPatch
	Schemas        []APISchema
	Sites          []Site
	Geo            GeoRuleConfig
	IPRules        []IPRule
	CCRules        []CCRule
	CustomRules    []CustomRule
	Groups         []CorazaGroup
	Coraza         CorazaConfig
	Semantic       SemanticConfig
	CrowdSec       CrowdSecConfig
	OpenAppSec     OpenAppSecConfig
	CC             CCConfig
}
type Verdict struct {
	Engine, AttackType, RuleID, RuleMsg, MatchedPayload, Action string
	StatusCode                                                  int
	Score                                                       float64
}

type EngineStatus struct {
	ID                string     `json:"id"`
	Name              string     `json:"name"`
	Enabled           bool       `json:"enabled"`
	Status            string     `json:"status"`
	Version           string     `json:"version"`
	MemoryMB          float64    `json:"memory_mb"`
	AvgLatencyMS      float64    `json:"avg_latency_ms"`
	Hits24h           int64      `json:"hits_24h"`
	Config            any        `json:"config"`
	RuleCount         int        `json:"rule_count,omitempty"`
	GroupCount        int        `json:"group_count,omitempty"`
	EnabledGroupCount *int       `json:"enabled_group_count,omitempty"`
	LastSync          *time.Time `json:"last_sync,omitempty"`
	LastError         string     `json:"last_error,omitempty"`
	FeedbackLost      uint64     `json:"feedback_lost,omitempty"`
}
