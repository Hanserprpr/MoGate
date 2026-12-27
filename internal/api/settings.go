package api

import (
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"mogate/internal/cluster"
	"mogate/internal/model"
)

func validateSettings(v model.Settings) error {
	if (v.DigestSchedule != "daily" && v.DigestSchedule != "weekly") || v.DigestHour < 0 || v.DigestHour > 23 {
		return bad("invalid digest_schedule or digest_hour")
	}
	c := v.Cluster
	addr := c.RedisAddr
	if scheme, endpoint, ok := strings.Cut(addr, "://"); ok {
		if !strings.EqualFold(scheme, "redis") && !strings.EqualFold(scheme, "rediss") {
			return bad("invalid Redis address scheme")
		}
		addr = endpoint
	}
	host, port, err := net.SplitHostPort(addr)
	n, e := strconv.ParseUint(port, 10, 16)
	if err != nil || e != nil || host == "" || strings.ContainsAny(host, "/@?# \t\r\n") || n == 0 || c.RedisDB < 0 || c.SyncIntervalSec < 1 || c.SyncIntervalSec > 3600 || len(c.NodeID) > 128 || strings.ContainsAny(c.NodeID, "*?[]:\r\n ") {
		return bad("invalid cluster configuration")
	}
	if err := cluster.ValidateTLS(c); err != nil {
		return bad(err.Error())
	}
	if v.MaxConnsPerIP < 0 || v.SlowHeaderTimeoutSec < 1 || v.SlowHeaderTimeoutSec > 86400 || v.CertExpiryAlertDays < 1 || v.CertExpiryAlertDays > 3650 || v.EventAggregateWindowSec < 1 || v.EventAggregateWindowSec > 86400 {
		return bad("invalid connection, timeout, certificate or aggregation settings")
	}
	if v.PageTheme != model.PageThemeSafeLine && v.PageTheme != model.PageThemeLinear {
		return bad("invalid page_theme")
	}
	if v.ACMEHTTPPort < 1 || v.ACMEHTTPPort > 65535 {
		return bad("invalid acme_http_port")
	}
	if v.AlertMinIntervalSec < 1 || int64(v.AlertMinIntervalSec) > math.MaxInt64/int64(time.Second) {
		return bad("invalid alert_min_interval_sec")
	}
	if v.AlertBurstThreshold < 1 || v.AlertBurstThreshold > 10000 {
		return bad("invalid alert_burst_threshold")
	}
	if v.AlertBurstWindowSec < 1 || v.AlertBurstWindowSec > 86400 {
		return bad("invalid alert_burst_window_sec")
	}
	if len(v.AlertAttackTypes) > 32 {
		return bad("alert_attack_types allows at most 32 entries")
	}
	for _, name := range v.AlertAttackTypes {
		if name == "" || name != strings.TrimSpace(name) || utf8.RuneCountInString(name) > 64 || !utf8.ValidString(name) {
			return bad("invalid alert_attack_types entry")
		}
		for _, r := range name {
			if !unicode.IsPrint(r) {
				return bad("invalid alert_attack_types entry")
			}
		}
	}
	if v.LogRetentionDays < 1 || v.LogRetentionDays > 3650 {
		return bad("invalid log_retention_days")
	}
	switch v.AlertWebhookType {
	case "generic", "dingtalk", "feishu", "telegram", "wecom":
	default:
		return bad("invalid alert_webhook_type")
	}
	if v.AlertWebhookURL != "" || v.AlertEnabled {
		u, err := url.Parse(v.AlertWebhookURL)
		if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
			return bad("invalid alert_webhook_url")
		}
	}
	return nil
}

func (s *Server) settings(r *http.Request) (any, error) {
	s.write.Lock()
	defer s.write.Unlock()
	v, err := s.Store.Settings()
	if err != nil {
		return nil, err
	}
	// Decode over stored settings so an omitted alert_on_cert_expiry keeps
	// its value and an explicit false overrides the default of true.
	// An omitted theme keeps the stored value. Explicit null and empty
	// strings are invalid on PUT, unlike missing fields in legacy storage.
	old := v
	patch := struct {
		*model.Settings
		PageTheme            *string `json:"page_theme"`
		ClearPrometheusToken bool    `json:"clear_prometheus_token"`
		ClearRedisPassword   bool    `json:"clear_redis_password"`
		ClearRedisTLSKey     bool    `json:"clear_redis_tls_key"`
	}{Settings: &v, PageTheme: &v.PageTheme}
	if err = decode(r, &patch); err != nil {
		return nil, err
	}
	if patch.PageTheme == nil || *patch.PageTheme == "" {
		return nil, bad("invalid page_theme")
	}
	v.PageTheme = *patch.PageTheme
	if patch.ClearPrometheusToken {
		v.PrometheusToken = ""
	} else if v.PrometheusToken == "" {
		v.PrometheusToken = old.PrometheusToken
	}
	if patch.ClearRedisPassword {
		v.Cluster.RedisPassword = ""
	} else if old.Cluster.RedisPassword != "" {
		if v.Cluster.RedisPassword == "" {
			v.Cluster.RedisPassword = old.Cluster.RedisPassword
		}
		if v.Cluster.RedisAddr != old.Cluster.RedisAddr && v.Cluster.RedisPassword == old.Cluster.RedisPassword {
			return nil, bad("provide a new Redis password or clear it when changing redis_addr")
		}
	}
	if patch.ClearRedisTLSKey {
		v.Cluster.TLSClientKey = ""
		// A client certificate cannot be used without its private key.
		if v.Cluster.TLSClientCert == old.Cluster.TLSClientCert {
			v.Cluster.TLSClientCert = ""
		}
	} else if old.Cluster.TLSClientKey != "" {
		if v.Cluster.TLSClientKey == "" {
			v.Cluster.TLSClientKey = old.Cluster.TLSClientKey
		}
		if v.Cluster.TLSClientKey == old.Cluster.TLSClientKey &&
			(v.Cluster.RedisAddr != old.Cluster.RedisAddr || v.Cluster.TLSClientCert != old.Cluster.TLSClientCert) {
			return nil, bad("provide a new Redis TLS key or clear it when changing redis_addr or tls_client_cert")
		}
	}
	model.NormalizeSettings(&v)
	if err = validateSettings(v); err != nil {
		return nil, err
	}
	acl, err := s.adminPolicy(v, r)
	if err != nil {
		return nil, err
	}
	sites, err := s.Store.Sites()
	if err != nil {
		return nil, err
	}
	if err = s.applySites(sites, v, func() error {
		if err := s.Store.SaveSettings(v); err != nil {
			return err
		}
		s.configureServices(v)
		s.access.Store(acl)
		return nil
	}); err != nil {
		return nil, err
	}
	return publicSettings(v), nil
}

func (s *Server) testAlert(r *http.Request) (any, error) {
	v, err := s.Store.Settings()
	if err != nil {
		return nil, err
	}
	if r.ContentLength != 0 {
		if err = decode(r, &v); err != nil {
			return nil, err
		}
	}
	model.NormalizeSettings(&v)
	if err = validateSettings(v); err != nil {
		return nil, err
	}
	if v.AlertWebhookURL == "" {
		return nil, bad("alert_webhook_url required")
	}
	if err := sendWebhook(r.Context(), v, "墨关 MoGate 测试告警"); err != nil {
		return nil, err
	}
	return map[string]bool{"sent": true}, nil
}

func publicSettings(v model.Settings) model.Settings {
	v.PrometheusTokenSet = v.PrometheusToken != ""
	v.PrometheusToken = ""
	v.Cluster.RedisPasswordSet = v.Cluster.RedisPassword != ""
	v.Cluster.RedisPassword = ""
	v.Cluster.TLSClientKeySet = v.Cluster.TLSClientKey != ""
	v.Cluster.TLSClientKey = ""
	return v
}
func (s *Server) getSettings(r *http.Request) (any, error) {
	v, err := s.Store.Settings()
	if currentUser(r).Role != "admin" {
		v.AlertWebhookURL = ""
	}
	return publicSettings(v), err
}
