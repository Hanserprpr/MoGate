package model

import (
	"errors"
	"fmt"

	"regexp"
	"slices"
	"strings"
)

// SiteRealIP replaces global address resolution for one virtual host.
type SiteRealIP struct {
	Header         string   `json:"header"`
	TrustedProxies []string `json:"trusted_proxies"`
	Recursive      bool     `json:"recursive,omitempty"`
}

// Web settings travel with the site in backups and managed-node snapshots.
type WebConfig struct {
	PanelHTTP    *PanelHTTP  `json:"panel_http,omitempty"`
	PanelGuard   bool        `json:"panel_guard,omitempty"`
	DefaultProxy *HTTPPolicy `json:"default_proxy,omitempty"`
	RealIP       *SiteRealIP `json:"real_ip,omitempty"`
	HTTPPolicy
	BaotaCompat        bool             `json:"baota_compat,omitempty"`
	BaotaRedirectFirst bool             `json:"baota_redirect_first,omitempty"`
	Redirect497        bool             `json:"redirect_497,omitempty"`
	HTTP2              bool             `json:"http2,omitempty"`
	RedirectPort       int              `json:"redirect_port,omitempty"`
	RedirectCode       int              `json:"redirect_code,omitempty"`
	Maps               []VariableMap    `json:"maps,omitempty"`
	ClientCAPEM        string           `json:"client_ca_pem,omitempty"`
	OriginTLS          OriginTLS        `json:"origin_tls,omitzero"`
	AccessLog          *AccessLogConfig `json:"access_log,omitempty"`
	Modules            []string         `json:"modules,omitempty"`
}

type OriginTLS struct {
	CAPEM      string `json:"ca_pem,omitempty"`
	ServerName string `json:"server_name,omitempty"`
	CertPEM    string `json:"cert_pem,omitempty"`
	KeyPEM     string `json:"key_pem,omitempty"`
	KeyPEMSet  bool   `json:"key_pem_set,omitempty"`
}

type AccessLogConfig struct {
	LimitClientFields bool   `json:"limit_client_fields,omitempty"`
	Format            string `json:"format,omitempty"`
	RotateMB          int    `json:"rotate_mb,omitempty"`
	KeepDays          int    `json:"keep_days,omitempty"`
	KeepFiles         int    `json:"keep_files,omitempty"`
	Stdout            bool   `json:"stdout,omitempty"`
}

const TemplateTokenPattern = `\$(?:\$|\{[A-Za-z_0-9]+\}|[0-9]+|[A-Za-z_][A-Za-z_0-9]*)`

var logTokenPattern = regexp.MustCompile(TemplateTokenPattern)

func (cfg *AccessLogConfig) Validate() error {
	if cfg == nil {
		return nil
	}
	if cfg.RotateMB < 0 || cfg.RotateMB > 1024 || cfg.KeepDays < 0 || cfg.KeepDays > 365 ||
		cfg.KeepFiles < 0 || cfg.KeepFiles > 100 || len(cfg.Format) > 1024 || strings.ContainsAny(cfg.Format, "\x00\r\n") {
		return errors.New("日志轮转范围为 1–1024 MB、1–365 天、1–100 个文件，格式限 1024 字节单行")
	}
	for _, token := range logTokenPattern.FindAllString(cfg.Format, -1) {
		switch strings.Trim(token[1:], "{}") {
		case "$", "time_iso8601", "request_id", "remote_addr", "host", "request", "request_method", "request_uri", "uri", "upstream_http_x_request_id", "status", "request_length", "body_bytes_sent", "request_time", "upstream_addr", "upstream_response_time", "upstream_cache_status", "http_user_agent":
		default:
			return fmt.Errorf("不支持的访问日志变量 %s", token)
		}
	}
	return nil
}

type HTTPPolicy struct {
	AccessLogOff    bool         `json:"access_log_off,omitempty"`
	RequestHeaders  []HeaderRule `json:"request_headers,omitempty"`
	ResponseHeaders []HeaderRule `json:"response_headers,omitempty"`
	Rewrites        []Rewrite    `json:"rewrites,omitempty"`
	ErrorPages      []ErrorPage  `json:"error_pages,omitempty"`
	// Empty inherits. Existing native sites intercept upstream errors by
	// default. Imported Nginx rules explicitly use "off" unless configured.
	InterceptErrors   string        `json:"intercept_errors,omitempty"`
	ReplaceErrorPages bool          `json:"replace_error_pages,omitempty"`
	CORS              *CORSConfig   `json:"cors,omitempty"`
	Auth              *ExternalAuth `json:"auth,omitempty"`
	Proxy             ProxyOptions  `json:"proxy,omitzero"`
	Compression       *Compression  `json:"compression,omitempty"`
	Cache             *ProxyCache   `json:"cache,omitempty"`
}

type ProxyOptions struct {
	ConnectTimeoutSec int    `json:"connect_timeout_sec,omitempty"`
	ReadTimeoutSec    int    `json:"read_timeout_sec,omitempty"`
	SendTimeoutSec    int    `json:"send_timeout_sec,omitempty"`
	ClientTimeoutSec  int    `json:"client_timeout_sec,omitempty"`
	Retries           *int   `json:"retries,omitempty"`
	MaxBodyBytes      int64  `json:"max_body_bytes,omitempty"`
	RequestBuffering  string `json:"request_buffering,omitempty"` // on / off
	Buffering         string `json:"buffering,omitempty"`         // on / off (immediate flush)
	BufferKB          int    `json:"buffer_kb,omitempty"`
	LimitRateKB       int    `json:"limit_rate_kb,omitempty"`
	LimitAfterKB      int    `json:"limit_after_kb,omitempty"`
}

// Zero explicitly disables inherited retries. Absence inherits the site.
func (p ProxyOptions) RetryCount() int {
	if p.Retries == nil {
		return 0
	}
	return *p.Retries
}

type HeaderRule struct {
	Name  string `json:"name"`
	Value string `json:"value,omitempty"`
	Op    string `json:"op,omitempty"` // set / add / remove
}

var httpHeaderVariable = regexp.MustCompile(`^\$(?:http_[a-zA-Z0-9_]+|\{http_[a-zA-Z0-9_]+\})$`)

// Header rules are visible to console readers and in redacted exports.
// For credential headers allow removal or forwarding an incoming value only.
func (h HeaderRule) SafeValue() bool {
	if h.Value == "" {
		return true
	}
	switch strings.ToLower(h.Name) {
	case "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token", "x-access-token", "x-origin-verify":
		return httpHeaderVariable.MatchString(h.Value)
	}
	return true
}

type CORSConfig struct {
	Origins     []string `json:"origins"`
	Methods     []string `json:"methods,omitempty"`
	Headers     []string `json:"headers,omitempty"`
	Expose      []string `json:"expose,omitempty"`
	Credentials bool     `json:"credentials,omitempty"`
	MaxAge      int      `json:"max_age,omitempty"`
}

type ExternalAuth struct {
	URL         string   `json:"url"`
	TimeoutSec  int      `json:"timeout_sec,omitempty"`
	CopyHeaders []string `json:"copy_headers,omitempty"`
}

type Compression struct {
	Gzip     bool     `json:"gzip,omitempty"`
	Brotli   bool     `json:"brotli,omitempty"`
	Level    int      `json:"level,omitempty"`
	MinBytes int      `json:"min_bytes,omitempty"`
	Types    []string `json:"types,omitempty"`
}

type ProxyCache struct {
	// Both zero disables inheritance. Older nodes see TTL=0 for smart caches.
	TTL      int    `json:"ttl"`
	SmartTTL int    `json:"smart_ttl,omitempty"` // upper bound in seconds, requires explicit origin freshness
	Stale    int    `json:"stale,omitempty"`
	Key      string `json:"key,omitempty"`
	MaxMB    int    `json:"max_mb,omitempty"`
	ObjectKB int    `json:"object_kb,omitempty"`
}

type ErrorPage struct {
	Code   int    `json:"code"`
	Named  string `json:"named,omitempty"`  // Internal status route only.
	Status int    `json:"status,omitempty"` // Zero uses the named return status.
	HTML   string `json:"html,omitempty"`
	Root   string `json:"root,omitempty"`
	File   string `json:"file,omitempty"`
}

type RouteCondition struct {
	Source string `json:"source"`
	Op     string `json:"op"` // eq / ne / regex / iregex / nregex / niregex / prefix
	Value  string `json:"value"`
}

type VariableMap struct {
	Name    string    `json:"name"`
	Source  string    `json:"source"`
	Cases   []MapCase `json:"cases"`
	Default string    `json:"default,omitempty"`
}

type MapCase struct {
	Match      string `json:"match"`
	Regex      bool   `json:"regex,omitempty"`
	IgnoreCase bool   `json:"ignore_case,omitempty"`
	Value      string `json:"value"`
}

type Rewrite struct {
	Pattern     string           `json:"pattern"`
	Replacement string           `json:"replacement"`
	IgnoreCase  bool             `json:"ignore_case,omitempty"`
	Code        int              `json:"code,omitempty"` // 0 internal, redirect, or conditional Nginx return 403/404
	DropQuery   bool             `json:"drop_query,omitempty"`
	Rematch     bool             `json:"rematch,omitempty"`
	When        []RouteCondition `json:"when,omitempty"`
	// Ordered assignments run once after When matches. A set-only step
	// continues to the next rule without changing the request URI.
	Set         []RewriteAssignment `json:"set,omitempty"`
	NginxReturn bool                `json:"nginx_return,omitempty"`
}

type RewriteAssignment struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Redirect struct {
	Code     int    `json:"code"`
	Location string `json:"location"`
}

type AppGateway struct {
	Protocol string     `json:"protocol"` // fastcgi / uwsgi / scgi
	Address  string     `json:"address"`  // host:port or unix:/absolute/path
	Root     string     `json:"root,omitempty"`
	Script   string     `json:"script,omitempty"` // fixed front controller, relative to root
	Params   []AppParam `json:"params,omitempty"`
}

type AppParam struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type StreamConfig struct {
	Protocol          string     `json:"protocol"` // tcp / udp
	Target            string     `json:"target,omitempty"`
	SNI               []SNIRoute `json:"sni,omitempty"`
	AllowedCIDRs      []string   `json:"allowed_cidrs,omitempty"`
	IdleTimeoutSec    int        `json:"idle_timeout_sec,omitempty"`
	ConnectTimeoutSec int        `json:"connect_timeout_sec,omitempty"`
	MaxSessions       int        `json:"max_sessions,omitempty"`
	LimitRateKB       int        `json:"limit_rate_kb,omitempty"`
}

type SNIRoute struct {
	Name   string `json:"name"`
	Target string `json:"target"`
}

func (s *StreamConfig) Clone() *StreamConfig {
	if s == nil {
		return nil
	}
	c := *s
	c.AllowedCIDRs = slices.Clone(s.AllowedCIDRs)
	c.SNI = slices.Clone(s.SNI)
	return &c
}

func (s *WebConfig) Clone() *WebConfig {
	if s == nil {
		return nil
	}
	c := *s
	c.HTTPPolicy = *s.HTTPPolicy.Clone()
	c.PanelHTTP = s.PanelHTTP.Clone()
	c.DefaultProxy = s.DefaultProxy.Clone()
	c.Maps = slices.Clone(s.Maps)
	for i := range c.Maps {
		c.Maps[i].Cases = slices.Clone(c.Maps[i].Cases)
	}
	c.Modules = slices.Clone(s.Modules)
	if s.RealIP != nil {
		c.RealIP = new(*s.RealIP)
		c.RealIP.TrustedProxies = slices.Clone(s.RealIP.TrustedProxies)
	}
	if s.AccessLog != nil {
		c.AccessLog = new(*s.AccessLog)
	}
	return &c
}

func (s *HTTPPolicy) Clone() *HTTPPolicy {
	if s == nil {
		return nil
	}
	c := *s
	if s.Proxy.Retries != nil {
		c.Proxy.Retries = new(*s.Proxy.Retries)
	}
	c.RequestHeaders = slices.Clone(s.RequestHeaders)
	c.ResponseHeaders = slices.Clone(s.ResponseHeaders)
	c.ErrorPages = slices.Clone(s.ErrorPages)
	c.Rewrites = slices.Clone(s.Rewrites)
	for i := range c.Rewrites {
		c.Rewrites[i].When = slices.Clone(c.Rewrites[i].When)
		c.Rewrites[i].Set = slices.Clone(c.Rewrites[i].Set)
	}
	if s.CORS != nil {
		c.CORS = new(*s.CORS)
		c.CORS.Origins = slices.Clone(s.CORS.Origins)
		c.CORS.Methods = slices.Clone(s.CORS.Methods)
		c.CORS.Headers = slices.Clone(s.CORS.Headers)
		c.CORS.Expose = slices.Clone(s.CORS.Expose)
	}
	if s.Auth != nil {
		c.Auth = new(*s.Auth)
		c.Auth.CopyHeaders = slices.Clone(s.Auth.CopyHeaders)
	}
	if s.Compression != nil {
		c.Compression = new(*s.Compression)
		c.Compression.Types = slices.Clone(s.Compression.Types)
	}
	if s.Cache != nil {
		c.Cache = new(*s.Cache)
	}
	return &c
}
func (s Site) HTTP2Enabled() bool { return s.WSGRPCInspect || s.Web != nil && s.Web.HTTP2 }
