package model

type AuthGateConfig struct {
	Enabled      bool     `json:"enabled"`
	Username     string   `json:"username"`
	PasswordHash string   `json:"password_hash,omitempty"`
	PasswordSet  bool     `json:"password_set"`
	TTLSec       int      `json:"ttl_sec"`
	Title        string   `json:"title"`
	ExcludePaths []string `json:"exclude_paths"`
}

func (c *AuthGateConfig) Redact() {
	c.PasswordSet = c.PasswordHash != ""
	c.PasswordHash = ""
}

type HotlinkConfig struct {
	Enabled           bool     `json:"enabled"`
	AllowedDomains    []string `json:"allowed_domains"`
	AllowEmptyReferer bool     `json:"allow_empty_referer"`
	Extensions        []string `json:"extensions"`
}

type SecurityHeadersConfig struct {
	Enabled             bool   `json:"enabled"`
	HSTS                bool   `json:"hsts"`
	XFrameOptions       string `json:"x_frame_options"`
	XContentTypeNosniff bool   `json:"x_content_type_nosniff"`
	ReferrerPolicy      string `json:"referrer_policy"`
	CSP                 string `json:"csp"`
	Overwrite           bool   `json:"overwrite"`
}

type UploadGuardConfig struct {
	Enabled           bool     `json:"enabled"`
	MaxBodyMB         int      `json:"max_body_mb"`
	BlockedExtensions []string `json:"blocked_extensions"`
	AllowedExtensions []string `json:"allowed_extensions"`
}

func normalizeGateway(s *Site) {
	if s.HTTPSPort == 0 {
		s.HTTPSPort = 443
	}
	g := &s.AuthGate
	if g.Username == "" {
		g.Username = "guest"
	}
	if g.TTLSec == 0 {
		g.TTLSec = 86400
	}
	if g.Title == "" {
		g.Title = "受保护站点 · 请先验证身份"
	}
	g.PasswordSet = g.PasswordHash != ""
	g.ExcludePaths = append([]string{}, g.ExcludePaths...)
	h := &s.Hotlink
	if h.Extensions == nil {
		if !h.Enabled && h.AllowedDomains == nil {
			h.AllowEmptyReferer = true
		}
		h.Extensions = []string{".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".mp4", ".pdf"}
	}
	h.AllowedDomains = append([]string{}, h.AllowedDomains...)
	h.Extensions = append([]string{}, h.Extensions...)
	if s.SecurityHeaders == (SecurityHeadersConfig{}) {
		s.SecurityHeaders = SecurityHeadersConfig{HSTS: true, XFrameOptions: "SAMEORIGIN", XContentTypeNosniff: true, ReferrerPolicy: "strict-origin-when-cross-origin"}
	}
	u := &s.UploadGuard
	if u.MaxBodyMB == 0 {
		u.MaxBodyMB = 10
	}
	if u.BlockedExtensions == nil {
		u.BlockedExtensions = []string{".php", ".phtml", ".jsp", ".asp", ".aspx", ".sh", ".exe", ".bat"}
	}
	u.BlockedExtensions = append([]string{}, u.BlockedExtensions...)
	u.AllowedExtensions = append([]string{}, u.AllowedExtensions...)
}
