package api

import (
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"mogate/internal/engine"
	"mogate/internal/engine/apishield"
	"mogate/internal/engine/coraza"
	"mogate/internal/engine/crowdsec"
	"mogate/internal/model"
	"mogate/internal/proxy"
)

const backupVersion = 3

type backupEngines struct {
	Semantic   *model.SemanticConfig   `json:"semantic,omitempty"`
	Coraza     *model.CorazaConfig     `json:"coraza"`
	CrowdSec   *model.CrowdSecConfig   `json:"crowdsec"`
	OpenAppSec *model.OpenAppSecConfig `json:"openappsec"`
	CC         *model.CCConfig         `json:"cc"`
}

type backupBundle struct {
	Presets     []model.Preset       `json:"presets"`
	Patches     []model.VirtualPatch `json:"patches"`
	Schemas     []model.APISchema    `json:"api_schemas"`
	Version     int                  `json:"version"`
	ExportedAt  time.Time            `json:"exported_at"`
	Redacted    bool                 `json:"redacted"`
	Sites       []model.Site         `json:"sites"`
	IPRules     []model.IPRule       `json:"ip_rules"`
	Groups      []model.CorazaGroup  `json:"coraza_groups"`
	CustomRules []model.CustomRule   `json:"custom_rules"`
	CCRules     []model.CCRule       `json:"cc_rules"`
	Geo         *model.GeoRuleConfig `json:"geo_rule"`
	Engines     backupEngines        `json:"engines"`
	Settings    *model.Settings      `json:"settings"`
}

func (s *Server) exportBackup(r *http.Request) (any, error) {
	redact := true
	if r.Method == http.MethodPost {
		var req struct {
			IncludeSecrets bool   `json:"include_secrets"`
			Password       string `json:"password"`
			TOTPCode       string `json:"totp_code"`
		}
		if err := decode(r, &req); err != nil {
			return nil, err
		}
		if req.IncludeSecrets {
			u := currentUser(r)
			if u.Role != "admin" {
				return nil, &clientError{403, "insufficient permissions"}
			}
			if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.Password)) != nil ||
				(u.TOTPEnabled && !validTOTP(u.TOTPSecret, req.TOTPCode, time.Now().UTC())) {
				return nil, unauthorized
			}
			redact = false
		}
	} else if r.URL.Query().Get("include_secrets") == "true" {
		return nil, bad("含密钥导出必须使用 POST /api/v1/system/backup/export 并完成二次认证")
	}

	s.write.Lock()
	defer s.write.Unlock()
	if !redact {
		// Credentials or permissions may have changed during bcrypt verification.
		if _, err := s.resolveSession(currentAuth(r).session); err != nil {
			return nil, err
		}
	}
	p, err := s.loadPolicy()
	if err != nil {
		return nil, err
	}
	cfg, err := s.Store.Settings()
	if err != nil {
		return nil, err
	}
	if redact {
		cfg = publicSettings(cfg)
		cfg.AlertWebhookURL = ""
		p.CrowdSec.APIKey = ""
		p.OpenAppSec.AgentToken = ""
		for i := range p.Patches {
			p.Patches[i].SourceURL = ""
		}
	}
	for i := range p.Sites {
		site := &p.Sites[i]
		site.AuthGate.Redact()
		site.Requests24h, site.Blocked24h = 0, 0
		if redact {
			site.KeyPEM = ""
			redactOriginKey(site)
		}
	}
	for i := range p.Groups {
		p.Groups[i].Hits24h = 0
	}
	return backupBundle{
		Presets: p.Presets, Patches: p.Patches, Schemas: p.Schemas, Version: backupVersion, ExportedAt: time.Now().UTC(), Redacted: redact,
		Sites: p.Sites, IPRules: p.IPRules, Groups: p.Groups, CustomRules: p.CustomRules, CCRules: p.CCRules,
		Geo: &p.Geo, Engines: backupEngines{Coraza: &p.Coraza, Semantic: &p.Semantic, CrowdSec: &p.CrowdSec, OpenAppSec: &p.OpenAppSec, CC: &p.CC}, Settings: &cfg,
	}, nil
}

// Preserve order for equal-priority rules. A supplied record replaces the
// entire record with the same ID, never just its non-zero fields.
func importRecords[T any](old, incoming []T, merge bool, key func(T) string) ([]T, error) {
	out := make([]T, 0, len(incoming))
	indexes := make(map[string]int)
	if merge {
		out = append(out, old...)
		for i, v := range out {
			indexes[key(v)] = i
		}
	}
	seen := make(map[string]bool, len(incoming))
	for _, v := range incoming {
		id := key(v)
		if id == "" || id == "*" || id == "." || id == ".." || strings.TrimSpace(id) != id || strings.ContainsAny(id, "/\r\n\x00") || seen[id] {
			return nil, bad("invalid or duplicate record id")
		}
		seen[id] = true
		if i, ok := indexes[id]; ok {
			out[i] = v
		} else {
			out = append(out, v)
		}
	}
	return out, nil
}

func (b backupBundle) resolve(p model.Policy, cfg model.Settings, merge bool) (model.Policy, model.Settings, error) {
	fail := func(err error) (model.Policy, model.Settings, error) { return model.Policy{}, model.Settings{}, err }
	if b.Version != backupVersion {
		return fail(bad("unsupported backup version"))
	}
	e := b.Engines
	if !merge && (b.Sites == nil || b.IPRules == nil || b.Groups == nil || b.CustomRules == nil || b.CCRules == nil || b.Geo == nil || b.Settings == nil || e.Coraza == nil || e.CrowdSec == nil || e.OpenAppSec == nil || e.CC == nil) {
		return fail(bad("replace requires a complete backup"))
	}
	// Restore omitted keys only for the same certificate or LAPI. Never
	// transfer a previously stored credential to a new destination.
	{
		byID := make(map[string]model.Site, len(p.Sites))
		for _, v := range p.Sites {
			byID[v.ID] = v
		}
		for i := range b.Sites {
			v := &b.Sites[i]
			if prev, ok := byID[v.ID]; ok && b.Redacted {
				restoreOriginKey(v, prev)
			}
			v.AuthGate.PasswordHash = ""
			if prev, ok := byID[v.ID]; ok && v.AuthGate.Username == prev.AuthGate.Username {
				v.AuthGate.PasswordHash = prev.AuthGate.PasswordHash
			}
			if v.AuthGate.Enabled && v.AuthGate.PasswordHash == "" {
				return fail(bad("set a site authentication password before restoring an enabled gate"))
			}
			if prev, ok := byID[v.ID]; b.Redacted && ok && v.KeyPEM == "" && v.CertPEM == prev.CertPEM {
				v.KeyPEM = prev.KeyPEM
			}
		}
		if c := e.CrowdSec; b.Redacted && c != nil && c.APIKey == "" {
			if strings.TrimRight(c.LAPIURL, "/") == strings.TrimRight(p.CrowdSec.LAPIURL, "/") {
				c.APIKey = p.CrowdSec.APIKey
			}
			if c.APIKey == "" && p.CrowdSec.APIKey != "" {
				return fail(bad("supply api_key for the new CrowdSec LAPI"))
			}
		}
	}
	if b.Settings != nil {
		if b.Redacted {
			if b.Settings.AlertWebhookURL == "" {
				b.Settings.AlertWebhookURL = cfg.AlertWebhookURL
			}
			if b.Settings.PrometheusToken == "" {
				b.Settings.PrometheusToken = cfg.PrometheusToken
			}
			if b.Settings.Cluster.RedisPassword == "" && b.Settings.Cluster.RedisAddr == cfg.Cluster.RedisAddr {
				b.Settings.Cluster.RedisPassword = cfg.Cluster.RedisPassword
			}
			if c := &b.Settings.Cluster; c.TLSClientKey == "" && c.RedisAddr == cfg.Cluster.RedisAddr && c.TLSClientCert == cfg.Cluster.TLSClientCert {
				c.TLSClientKey = cfg.Cluster.TLSClientKey
			}
		}
		cfg = *b.Settings
		model.NormalizeSettings(&cfg)
	}
	if b.Geo != nil {
		p.Geo = *b.Geo
	}
	if e.Semantic != nil {
		p.Semantic = *e.Semantic
	}
	if e.Coraza != nil {
		p.Coraza = *e.Coraza
	}
	if e.CrowdSec != nil {
		p.CrowdSec = *e.CrowdSec
	}
	if e.OpenAppSec != nil {
		if b.Redacted && e.OpenAppSec.AgentToken == "" {
			e.OpenAppSec.AgentToken = p.OpenAppSec.AgentToken
		}
		e.OpenAppSec.UpdateToken("", false)
		p.OpenAppSec = *e.OpenAppSec
	}
	if e.CC != nil {
		p.CC = *e.CC
	}
	var err error
	if p.Sites, err = importRecords(p.Sites, b.Sites, merge, func(v model.Site) string { return v.ID }); err != nil {
		return fail(err)
	}
	if p.IPRules, err = importRecords(p.IPRules, b.IPRules, merge, func(v model.IPRule) string { return v.ID }); err != nil {
		return fail(err)
	}
	if p.CustomRules, err = importRecords(p.CustomRules, b.CustomRules, merge, func(v model.CustomRule) string { return v.ID }); err != nil {
		return fail(err)
	}
	if p.CCRules, err = importRecords(p.CCRules, b.CCRules, merge, func(v model.CCRule) string { return v.ID }); err != nil {
		return fail(err)
	}
	// CRS filenames and group identities are fixed by the embedded catalog.
	groups := make(map[string]string, len(p.Groups))
	for _, v := range p.Groups {
		groups[v.ID] = v.CRSFile
	}
	if p.Groups, err = importRecords(p.Groups, b.Groups, merge, func(v model.CorazaGroup) string { return v.ID }); err != nil {
		return fail(err)
	}
	if len(p.Groups) != len(groups) {
		return fail(bad("incomplete or unknown CRS groups"))
	}
	for _, group := range p.Groups {
		if file, ok := groups[group.ID]; !ok || group.CRSFile != file || strings.TrimSpace(group.Name) == "" {
			return fail(bad("invalid CRS group"))
		}
	}
	if err = b.resolveProtection(&p, merge); err != nil {
		return fail(err)
	}
	if err = validateBackup(&p, cfg); err != nil {
		return fail(err)
	}
	return p, cfg, nil
}

// The pipeline compiler and proxy bind step also validate the final snapshot
// before the SQLite transaction starts, including rules on disabled sites.
func validateBackup(p *model.Policy, cfg model.Settings) error {
	if err := validateSettings(cfg); err != nil {
		return err
	}
	if p.Coraza.ParanoiaLevel < 1 || p.Coraza.AnomalyThreshold < 1 || p.OpenAppSec.Mode == "" || p.Geo.Mode == "" || p.Geo.Action == "" {
		return bad("missing engine or geo configuration")
	}
	cs := p.CrowdSec
	cs.Enabled = true
	if err := crowdsec.Validate(cs); err != nil {
		return bad(err.Error())
	}
	ids := make(map[string]bool, len(p.Sites))
	for i := range p.Sites {
		v := &p.Sites[i]
		if strings.TrimSpace(v.Name) == "" {
			return bad("site name required")
		}
		if err := validateFeatures(*v); err != nil {
			return err
		}
		model.NormalizeSite(v)
		if err := proxy.ValidateSite(*v); err != nil {
			return bad(fmt.Sprintf("site %s: %v", v.ID, err))
		}
		ids[v.ID] = true
	}
	for _, v := range p.IPRules {
		if v.SiteID != "" && !ids[v.SiteID] || int64(v.DurationSeconds) > math.MaxInt64/int64(time.Second) || v.DurationSeconds > 0 && v.ExpiresAt == nil {
			return bad("invalid IP rule site or duration")
		}
	}
	validTarget := func(site, name string) bool {
		return (site == "" || site == "*" || ids[site]) && strings.TrimSpace(name) != ""
	}
	for i := range p.CustomRules {
		v := &p.CustomRules[i]
		if !validTarget(v.SiteID, v.Name) {
			return bad("invalid custom rule name or site")
		}
		v.GeneratedSecLang = engine.SecLang(*v)
	}
	for _, v := range p.CCRules {
		if !validTarget(v.SiteID, v.Name) {
			return bad("invalid CC rule name or site")
		}
	}
	return nil
}

func (s *Server) importBackup(r *http.Request) (any, error) {
	var input struct {
		Backup backupBundle `json:"backup"`
		Mode   string       `json:"mode"`
	}
	if err := decode(r, &input); err != nil {
		return nil, err
	}
	if input.Mode != "merge" && input.Mode != "replace" {
		return nil, bad("invalid import mode")
	}
	s.write.Lock()
	defer s.write.Unlock()
	state, err := s.Store.EmergencyStatus()
	if err != nil {
		return nil, err
	}
	if state.Active {
		return nil, bad("请先恢复常态再导入配置")
	}
	current, err := s.loadPolicy()
	if err != nil {
		return nil, err
	}
	settings, err := s.Store.Settings()
	if err != nil {
		return nil, err
	}
	b := input.Backup
	p, cfg, err := b.resolve(current, settings, input.Mode == "merge")
	if err != nil {
		return nil, err
	}
	acl, err := s.adminPolicy(cfg, r)
	if err != nil {
		return nil, err
	}
	publish, err := s.pipeline.Prepare(p)
	if err != nil {
		return nil, bad(err.Error())
	}
	if err := s.applySites(p.Sites, cfg, func() error {
		if err := s.Store.ReplaceConfig(p, cfg); err != nil {
			return err
		}
		s.configureServices(cfg)
		s.access.Store(acl)
		publish()
		return nil
	}); err != nil {
		return nil, err
	}
	return map[string]any{"imported_sites": len(b.Sites), "imported_rules": len(b.IPRules) + len(b.CustomRules) + len(b.CCRules), "message": "配置已导入并热重载"}, nil
}

// Builtin definitions come from the running binary. A backup may change
// their activation and scope, never the list of exempted CRS rule IDs.
func (b backupBundle) resolveProtection(p *model.Policy, merge bool) error {
	exists := func(id string) bool {
		return slices.ContainsFunc(p.Sites, func(v model.Site) bool { return v.ID == id })
	}
	var err error
	if b.Presets != nil {
		if !merge {
			p.Presets = model.DefaultPresets()
		}
		for _, v := range b.Presets {
			i := slices.IndexFunc(p.Presets, func(old model.Preset) bool { return old.ID == v.ID })
			if i < 0 || v.SiteID != "" && !exists(v.SiteID) {
				return bad("invalid preset or site")
			}
			p.Presets[i].Enabled, p.Presets[i].SiteID = v.Enabled, v.SiteID
		}
	}
	for i, v := range p.Presets {
		if v.SiteID != "" && !exists(v.SiteID) {
			p.Presets[i].Enabled = false
			p.Presets[i].SiteID = ""
		}
	}
	if b.Patches != nil {
		old := p.Patches
		if !merge {
			p.Patches = model.DefaultPatches()
		}
		for i, v := range b.Patches {
			j := slices.IndexFunc(old, func(prev model.VirtualPatch) bool { return prev.ID == v.ID })
			if j >= 0 && old[j].Builtin {
				b.Patches[i] = old[j]
				b.Patches[i].Enabled = v.Enabled
			} else if v.Builtin {
				return bad("unknown builtin patch")
			} else if b.Redacted && v.SourceURL == "" && j >= 0 && v.SecLang == old[j].SecLang {
				b.Patches[i].SourceURL = old[j].SourceURL
			}
			b.Patches[i].Hits24h = 0
		}
		p.Patches, err = importRecords(p.Patches, b.Patches, true, func(v model.VirtualPatch) string { return v.ID })
		if err != nil {
			return err
		}
		if err := coraza.ValidatePatches(p.Patches); err != nil {
			return bad(err.Error())
		}
	}
	p.Schemas = slices.DeleteFunc(p.Schemas, func(v model.APISchema) bool { return !exists(v.SiteID) })
	if b.Schemas != nil {
		for i := range b.Schemas {
			if !exists(b.Schemas[i].SiteID) {
				return bad("unknown schema site")
			}
			if err := apishield.Parse(&b.Schemas[i]); err != nil {
				return bad(err.Error())
			}
		}
		p.Schemas, err = importRecords(p.Schemas, b.Schemas, merge, func(v model.APISchema) string { return v.SiteID })
	}
	return err
}
