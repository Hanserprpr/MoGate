package api

import (
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/net/idna"
	"mogate/internal/model"
	"mogate/internal/proxy"
)

// Compare complete URLs before NormalizeSite replaces the legacy URL with the
// first pool entry. An existing exception belongs only to this site.
func validateOperatorUpstreams(oldSite *model.Site, next model.Site) error {
	existing := make(map[string]bool)
	if oldSite != nil {
		existing[oldSite.Upstream] = true
		for _, upstream := range oldSite.Upstreams {
			existing[upstream.URL] = true
		}
	}
	check := func(raw string) error {
		if raw != "" && existing[raw] {
			return nil
		}
		u, err := url.Parse(raw)
		if err != nil || !allowedOperatorHost(u.Hostname()) {
			return &clientError{http.StatusForbidden, "运维员不可将站点上游指向本机、内网或元数据地址，请联系管理员配置"}
		}
		return nil
	}
	if next.Upstream != "" || len(next.Upstreams) == 0 {
		if err := check(next.Upstream); err != nil {
			return err
		}
	}
	for _, upstream := range next.Upstreams {
		if err := check(upstream.URL); err != nil {
			return err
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

func validateFeatures(site model.Site) error {
	if !site.BotChallenge.Valid() {
		return bad("invalid bot_challenge configuration")
	}
	if site.CRSOverride.ParanoiaLevel < 1 || site.CRSOverride.ParanoiaLevel > 4 || site.CRSOverride.AnomalyThreshold < 1 {
		return bad("invalid crs_override configuration")
	}
	if site.HealthCheck.IntervalSec < 1 || site.HealthCheck.TimeoutSec < 1 || site.HealthCheck.Path == "" {
		return bad("invalid health_check configuration")
	}
	if !site.VibeGuard.Valid() {
		return bad("invalid vibe_guard configuration")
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
	sites, err := s.Store.Sites()
	if err != nil {
		return nil, err
	}
	for i := range sites {
		s.proxy.CertStatus(r.Context(), sites[i]).Apply(&sites[i])
		redactSite(&sites[i])
		sites[i].Upstreams = s.proxy.UpstreamStats(sites[i])
		sites[i].WaitingRoomStats = s.proxy.WaitingRoomStats(sites[i])
	}
	return items(sites, nil)
}

func (s *Server) certStatus(r *http.Request) (any, error) {
	site, err := s.Store.Site(r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	return s.proxy.CertStatus(r.Context(), site), nil
}

func (s *Server) roomStats(r *http.Request) (any, error) {
	site, err := s.Store.Site(r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	return s.proxy.WaitingRoomStats(site), nil
}

func (s *Server) clearRoom(r *http.Request) (any, error) {
	site, err := s.Store.Site(r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	s.proxy.ClearWaitingRoom(site.ID)
	return struct{}{}, nil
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
}
