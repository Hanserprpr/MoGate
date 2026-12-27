package proxy

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/net/http/httpguts"
	"mogate/internal/model"
)

func validateGateway(site model.Site) error {
	if site.HTTPSPort < 1 || site.HTTPSPort > 65535 {
		return errors.New("invalid https_port")
	}
	if site.UploadGuard.MaxBodyMB < 1 || int64(site.UploadGuard.MaxBodyMB) > (1<<43)-1 {
		return errors.New("invalid upload_guard.max_body_mb")
	}
	cfg := site.AuthGate
	if cfg.TTLSec < 1 || cfg.TTLSec > 1<<31-1 {
		return errors.New("invalid auth_gate.ttl_sec")
	}
	if cfg.Enabled {
		if _, err := bcrypt.Cost([]byte(cfg.PasswordHash)); err != nil || strings.TrimSpace(cfg.Username) == "" {
			return errors.New("auth_gate requires a username and password")
		}
		if !httpguts.ValidHeaderFieldName("__mogate_site_auth_" + site.ID) {
			return errors.New("invalid site id for auth_gate")
		}
	}
	for _, p := range cfg.ExcludePaths {
		if !strings.HasPrefix(p, "/") {
			return errors.New("invalid auth_gate.exclude_paths")
		}
	}
	h := site.SecurityHeaders
	for _, value := range []string{h.XFrameOptions, h.CSP, h.ReferrerPolicy} {
		if !httpguts.ValidHeaderFieldValue(value) {
			return errors.New("invalid security_headers value")
		}
	}
	return nil
}

func redirectHTTPS(w http.ResponseWriter, r *http.Request, port int, web *model.WebConfig) {
	code := http.StatusMovedPermanently
	if web != nil && web.RedirectCode != 0 {
		code = web.RedirectCode
	}
	host := hostName(r.Host)
	if host == "" || strings.ContainsAny(host, "/@?#\\") || (strings.Contains(host, ":") && net.ParseIP(host) == nil) {
		http.Error(w, "Invalid host", http.StatusBadRequest)
		return
	}
	if port != 443 {
		host = net.JoinHostPort(host, strconv.Itoa(port))
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), code)
}

func extensionMatches(filename string, extensions []string) bool {
	filename = strings.ToLower(filename)
	for _, ext := range extensions {
		ext = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(ext)), ".")
		if ext != "" && strings.HasSuffix(filename, "."+ext) {
			return true
		}
	}
	return false
}

func allowReferer(site model.Site, r *http.Request) bool {
	h := site.Hotlink
	if !extensionMatches(r.URL.Path, h.Extensions) {
		return true
	}
	if r.Referer() == "" {
		return h.AllowEmptyReferer
	}
	ref, err := url.Parse(r.Referer())
	if err != nil || ref.Hostname() == "" || (ref.Scheme != "http" && ref.Scheme != "https") {
		return false
	}
	host := hostName(ref.Host)
	for _, domains := range [][]string{site.Domains, h.AllowedDomains} {
		for _, pattern := range domains {
			pattern = hostName(strings.TrimSpace(pattern))
			if pattern == "*" {
				if host == hostName(r.Host) {
					return true
				}
			} else if host == pattern || strings.HasPrefix(pattern, "*.") && strings.HasSuffix(host, pattern[1:]) {
				return true
			}
		}
	}
	return false
}

func applySecurityHeaders(resp *http.Response, site model.Site) {
	h := site.SecurityHeaders
	if !h.Enabled {
		return
	}
	set := func(k, v string) {
		if v != "" && (h.Overwrite || len(resp.Header.Values(k)) == 0) {
			resp.Header.Set(k, v)
		}
	}
	state, _ := resp.Request.Context().Value(requestKey{}).(*requestState)
	if h.HSTS && state != nil && state.request.TLS != nil {
		set("Strict-Transport-Security", "max-age=31536000")
	}
	if h.XContentTypeNosniff {
		set("X-Content-Type-Options", "nosniff")
	}
	set("X-Frame-Options", h.XFrameOptions)
	set("Referrer-Policy", h.ReferrerPolicy)
	set("Content-Security-Policy", h.CSP)
}
