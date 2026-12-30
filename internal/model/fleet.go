package model

import (
	"encoding/json"
	"time"
)

// FleetBan is a temporary deny rule. The hub attributes it to the reporting node.
type FleetBan struct {
	IPCIDR    string    `json:"ip_cidr"`
	Reason    string    `json:"reason"`
	Source    string    `json:"source"`
	NodeID    string    `json:"node_id,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
}

// FleetNode combines registration details with the last reported heartbeat.
type FleetNode struct {
	Transport       string     `json:"transport,omitempty"`
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Group           string     `json:"group"`
	Status          string     `json:"status"` // online, offline, or error
	Version         string     `json:"version"`
	EngineVersion   string     `json:"engine_version"`
	IP              string     `json:"ip"`
	OSArch          string     `json:"os_arch"`
	AppliedRevision int64      `json:"applied_revision"`
	DesiredRevision int64      `json:"desired_revision"`
	SyncRequested   bool       `json:"sync_requested"`
	CPUPercent      float64    `json:"cpu_percent"`
	MemoryRSSMB     float64    `json:"memory_rss_mb"`
	QPS             float64    `json:"qps"`
	BlockedPS       float64    `json:"blocked_ps"`
	ActiveSites     int        `json:"active_sites"`
	DLPStats        DLPStats   `json:"dlp_stats"`
	LastError       string     `json:"last_error"`
	LastSeenAt      *time.Time `json:"last_seen_at"`
	CreatedAt       time.Time  `json:"created_at"`
	TokenHash       string     `json:"-"`
}

// FleetJoinDefaults is local to the Hub. Never persist a token or a copy of
// the Hub's own certificate here: that certificate may rotate.
type FleetJoinDefaults struct {
	HubURL    string `json:"hub_url"`
	TLSMode   string `json:"tls_mode"`
	CustomPin string `json:"custom_pin,omitempty"`
}

// FleetJoinToken authorizes a single registration before ExpiresAt.
type FleetJoinToken struct {
	ID         string     `json:"id"`
	NameHint   string     `json:"name_hint"`
	Group      string     `json:"group"`
	CreatedBy  string     `json:"created_by"`
	ExpiresAt  time.Time  `json:"expires_at"`
	UsedAt     *time.Time `json:"used_at"`
	UsedByNode string     `json:"used_by_node"`
	CreatedAt  time.Time  `json:"created_at"`
	TokenHash  string     `json:"-"`
}

type FleetRegisterRequest struct {
	Token         string `json:"token"`
	Name          string `json:"name"`
	Group         string `json:"group"`
	Version       string `json:"version"`
	EngineVersion string `json:"engine_version"`
	OSArch        string `json:"os_arch"`
}

type FleetRegisterResponse struct {
	NodeID         string `json:"node_id"`
	NodeName       string `json:"node_name"`
	NodeToken      string `json:"node_token"`
	PolicyRevision int64  `json:"policy_revision"`
}

// LogWindow limits a read-only access log sample.
type LogWindow struct {
	DetailID string `json:"detail_id,omitempty"`
	Cursor   string `json:"cursor,omitempty"`
	Start    int64  `json:"start_ns,omitempty"`
	End      int64  `json:"end_ns,omitempty"`
	Country  string `json:"country,omitempty"`
	Method   string `json:"method,omitempty"`
	EventID  string `json:"event_id,omitempty"`
}

const (
	RuntimeInventory  = "inventory"
	RuntimeDecisions  = "decisions"
	DecisionPageSize  = 100
	MaxFleetDecisions = 150_000
)

// FleetRuntimeQuery selects one assigned site, or a node-wide decision page.
// Reports travel separately from the heartbeat.
type FleetRuntimeQuery struct {
	Collection string `json:"collection,omitempty"`
	Offset     int    `json:"offset,omitempty"`
	LogWindow
	ID      string `json:"id"`
	SiteID  string `json:"site_id"`
	Logs    bool   `json:"logs,omitempty"`
	Keyword string `json:"keyword,omitempty"`
	Status  int    `json:"status,omitempty"`
	Limit   int    `json:"limit,omitempty"`
}

type FleetHeartbeatRequest struct {
	CollectionsCapable bool               `json:"collections_capable,omitempty"`
	Observations       *FleetObservations `json:"observations,omitempty"`
	Rooms              *FleetRoomReport   `json:"rooms,omitempty"`
	RoomAcks           []FleetRoomAck     `json:"room_acks,omitempty"`
	Smart              *SmartPage         `json:"smart,omitempty"`
	RuntimeCapable     bool               `json:"runtime_capable,omitempty"`
	Version            string             `json:"version"`
	EngineVersion      string             `json:"engine_version"`
	OSArch             string             `json:"os_arch"`
	AppliedRevision    int64              `json:"applied_revision"`
	CPUPercent         float64            `json:"cpu_percent"`
	MemoryRSSMB        float64            `json:"memory_rss_mb"`
	QPS                float64            `json:"qps"`
	BlockedPS          float64            `json:"blocked_ps"`
	ActiveSites        int                `json:"active_sites"`
	DLPStats           DLPStats           `json:"dlp_stats"`
	LastError          string             `json:"last_error"`
	DynamicBans        []FleetBan         `json:"dynamic_bans,omitempty"` // Local adaptive bans only.
	KnownBansHash      string             `json:"known_bans_hash,omitempty"`
}

// FleetStreamFrame carries one request at a time, with independent Hub
// notifications. A timed-out exchange closes the connection before retry.
type FleetStreamFrame struct {
	Type         string                  `json:"type"`
	Heartbeat    json.RawMessage         `json:"heartbeat,omitempty"`
	Reply        *FleetHeartbeatResponse `json:"reply,omitempty"`
	Rooms        *FleetRoomReport        `json:"rooms,omitempty"`
	Revision     int64                   `json:"revision,omitempty"`
	WatchSeconds int                     `json:"watch_seconds,omitempty"`
}

// FleetCrowdSec is a small heartbeat hint. Decision sets travel separately
// so even a full LAPI refresh cannot crowd out heartbeats or room reports.
type FleetCrowdSec struct {
	Count    int       `json:"count"`
	Status   string    `json:"status"`
	Version  string    `json:"version,omitempty"`
	LastSync time.Time `json:"last_sync"`
}

type FleetCrowdSecSet struct {
	Version string     `json:"version"`
	Items   []Decision `json:"items"`
}

type FleetHeartbeatResponse struct {
	CrowdSec          *FleetCrowdSec      `json:"crowdsec,omitempty"`
	WSSCapable        bool                `json:"wss_capable,omitempty"`
	RoomClears        []FleetRoomClear    `json:"room_clears,omitempty"`
	Smart             *SmartPage          `json:"smart,omitempty"`
	TrafficEnabled    bool                `json:"traffic_enabled,omitempty"`
	RuntimeQueries    []FleetRuntimeQuery `json:"runtime_queries,omitempty"`
	DesiredRevision   int64               `json:"desired_revision"`
	SyncRequired      bool                `json:"sync_required"`
	BansHash          string              `json:"bans_hash"` // SHA-256 of the merged global ban set.
	GlobalBans        []FleetBan          `json:"global_bans,omitempty"`
	GlobalBansChanged bool                `json:"global_bans_changed"` // True with an empty list clears previous bans.
}

// FleetNodeSettings explicitly limits which settings a hub may replace.
// Administration, alert credentials and cluster configuration stay local.
type FleetNodeSettings struct {
	PageTheme               string   `json:"page_theme"`
	BlockPageTitle          string   `json:"block_page_title"`
	BlockPageSubtitle       string   `json:"block_page_subtitle"`
	BlockPageHTML           string   `json:"block_page_html"`
	HideEngineHeaders       bool     `json:"hide_engine_headers"`
	RealIPMode              string   `json:"real_ip_mode"`
	RealIPHeader            string   `json:"real_ip_header"`
	TrustedProxies          []string `json:"trusted_proxies"`
	MaxConnsPerIP           int      `json:"max_conns_per_ip"`
	SlowHeaderTimeoutSec    int      `json:"slow_header_timeout_sec"`
	EventAggregateWindowSec int      `json:"event_aggregate_window_sec"`
	AutoTLSOpen             bool     `json:"auto_tls_open"`
	ACMEEmail               string   `json:"acme_email"`
	ACMEStaging             bool     `json:"acme_staging"`
	ACMEHTTPPort            int      `json:"acme_http_port"`
}

// FleetSnapshot is the policy selected for a single managed node.
type FleetSnapshot struct {
	Revision    int64             `json:"revision"`
	GeneratedAt time.Time         `json:"generated_at"`
	NodeID      string            `json:"node_id"`
	SHA256      string            `json:"sha256"`
	Sites       []Site            `json:"sites"`
	IPRules     []IPRule          `json:"ip_rules"`
	Groups      []CorazaGroup     `json:"groups"`
	CustomRules []CustomRule      `json:"custom_rules"`
	CCRules     []CCRule          `json:"cc_rules"`
	Presets     []Preset          `json:"presets"`
	Patches     []VirtualPatch    `json:"patches"`
	Schemas     []APISchema       `json:"schemas"`
	Geo         GeoRuleConfig     `json:"geo"`
	Coraza      CorazaConfig      `json:"coraza"`
	Semantic    SemanticConfig    `json:"semantic"`
	CrowdSec    CrowdSecConfig    `json:"crowdsec"`
	OpenAppSec  OpenAppSecConfig  `json:"openappsec"`
	CC          CCConfig          `json:"cc"`
	Settings    FleetNodeSettings `json:"settings"`
}

type FleetEventsRequest struct {
	Events []AttackEvent `json:"events"`
}

type FleetSummary struct {
	TotalNodes        int     `json:"total_nodes"`
	OnlineNodes       int     `json:"online_nodes"`
	OfflineNodes      int     `json:"offline_nodes"`
	ErrorNodes        int     `json:"error_nodes"`
	TotalQPS          float64 `json:"total_qps"`
	TotalBlockedPS    float64 `json:"total_blocked_ps"`
	TotalMemoryMB     float64 `json:"total_memory_mb"`
	PolicyRevision    int64   `json:"policy_revision"`
	SharedDynamicBans int     `json:"shared_dynamic_bans"`
	Mode              string  `json:"mode"`
	HubURL            string  `json:"hub_url"`
	NodeID            string  `json:"node_id"`
	NodeName          string  `json:"node_name"`
}

// FleetAgentConfig contains the node credential. Keep it private to the
// agent in <data-dir>/fleet-agent.json (0600), never in API responses.
type FleetAgentConfig struct {
	HubURL     string    `json:"hub_url"`
	NodeID     string    `json:"node_id"`
	NodeName   string    `json:"node_name"`
	NodeToken  string    `json:"node_token"`
	HubCertPin string    `json:"hub_cert_pin"`
	JoinedAt   time.Time `json:"joined_at"`
}
