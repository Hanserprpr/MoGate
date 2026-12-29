package api

import (
	"errors"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"mogate/internal/engine"
	"mogate/internal/engine/coraza"
	"mogate/internal/engine/ipfilter"
	"mogate/internal/model"
	"mogate/internal/storage"
)

// Older rules predate business keys. Expose their effective default without
// rewriting otherwise unchanged records on startup.
func (s *Server) ccRules() ([]model.CCRule, error) {
	rules, err := s.Store.CCRules()
	for i := range rules {
		if rules[i].KeyType == "" {
			rules[i].KeyType = "ip"
		}
	}
	return rules, err
}

func (s *Server) loadPolicy() (model.Policy, error) {
	p, err := s.loadBasePolicy()
	if err != nil {
		return p, err
	}
	if p.Sites, err = s.Store.Sites(); err != nil {
		return p, err
	}
	if p.CCRules, err = s.ccRules(); err != nil {
		return p, err
	}
	if !p.CC.Enabled || !p.Coraza.Enabled {
		state, err := s.Store.EmergencyStatus()
		if err != nil {
			return p, err
		}
		p.EmergencySites = state.SiteIDs
	}
	return p, nil
}

// Emergency transitions supply sites and CC rules from the pending transaction.
func (s *Server) loadBasePolicy() (model.Policy, error) {
	var p model.Policy
	var err error
	if p.IPRules, err = s.Store.IPRules(); err != nil {
		return p, err
	}
	if p.CustomRules, err = s.Store.CustomRules(); err != nil {
		return p, err
	}
	if p.Groups, err = s.Store.Groups(); err != nil {
		return p, err
	}
	if p.Presets, err = s.Store.Presets(); err != nil {
		return p, err
	}
	if p.Patches, err = s.Store.Patches(); err != nil {
		return p, err
	}
	if p.Schemas, err = s.Store.Schemas(); err != nil {
		return p, err
	}
	p.Groups = coraza.GroupCounts(p.Groups)
	if err := s.Store.Engine("semantic", &p.Semantic); errors.Is(err, storage.ErrNotFound) {
		p.Semantic = model.DefaultSemanticConfig()
	} else if err != nil {
		return p, err
	}
	for name, dest := range map[string]any{"geo": &p.Geo, "coraza": &p.Coraza, "crowdsec": &p.CrowdSec, "openappsec": &p.OpenAppSec, "cc": &p.CC} {
		if err = s.Store.Engine(name, dest); err != nil {
			return p, err
		}
	}
	return p, nil
}

// The caller holds write from loading the snapshot through publication. The
// validation pass uses the same compiler as Reload, before changing SQLite.
func (s *Server) apply(p model.Policy, save func() error) error {
	commit, err := s.pipeline.Prepare(p)
	if err != nil {
		return bad(err.Error())
	}
	if err := save(); err != nil {
		return err
	}
	commit()
	return nil
}

func (s *Server) ipRules(r *http.Request) (any, error) {
	kind := r.URL.Query().Get("list_type")
	if kind != "" && kind != "whitelist" && kind != "blacklist" {
		return nil, bad("invalid list_type")
	}
	rules, err := s.Store.IPRules()
	if kind != "" {
		rules = slices.DeleteFunc(rules, func(v model.IPRule) bool { return v.ListType != kind })
	}
	return items(rules, err)
}

func confirmPermanent(r *http.Request, confirmed bool) error {
	if currentUser(r).Role != "admin" {
		return &clientError{403, "仅管理员可永久封禁"}
	}
	if !confirmed {
		return bad("永久封禁需要显式确认 confirm_permanent")
	}
	return nil
}

func (s *Server) createIP(r *http.Request) (any, error) {
	var input struct {
		model.IPRule
		ConfirmPermanent bool `json:"confirm_permanent"`
	}
	if err := decode(r, &input); err != nil {
		return nil, err
	}
	rule := input.IPRule
	if rule.ListType == "blacklist" && rule.DurationSeconds == 0 {
		if err := confirmPermanent(r, input.ConfirmPermanent); err != nil {
			return nil, err
		}
	}
	return s.addIP(rule, "manual")
}

// Only guard newly requested bans. Broader policies such as deny-all,
// allowlists and previously saved rules retain their existing semantics.
func validateNewIPRule(rule model.IPRule) error {
	if err := ipfilter.Validate(rule); err != nil {
		return bad(err.Error())
	}
	if rule.ListType == "blacklist" {
		addr, err := netip.ParseAddr(rule.IPCIDR)
		if err != nil {
			prefix, _ := netip.ParsePrefix(rule.IPCIDR)
			addr = prefix.Masked().Addr()
		}
		if addr.Unmap().IsLoopback() {
			return bad("不能封禁本机回环地址或回环网段，请先核对真实客户端 IP。")
		}
	}
	return nil
}

func (s *Server) addIP(rule model.IPRule, source string) (model.IPRule, error) {
	rule.IPCIDR = strings.TrimSpace(rule.IPCIDR)
	if err := validateNewIPRule(rule); err != nil {
		return model.IPRule{}, err
	}
	if rule.DurationSeconds < 0 || int64(rule.DurationSeconds) > math.MaxInt64/int64(time.Second) {
		return model.IPRule{}, bad("invalid duration_seconds")
	}
	s.write.Lock()
	defer s.write.Unlock()
	p, err := s.loadPolicy()
	if err != nil {
		return model.IPRule{}, err
	}
	if rule.SiteID != "" && !slices.ContainsFunc(p.Sites, func(site model.Site) bool { return site.ID == rule.SiteID }) {
		return model.IPRule{}, bad("unknown site_id")
	}
	rule.ID, rule.Source, rule.CreatedAt, rule.ExpiresAt = model.NewID("ip"), source, time.Now().UTC(), nil
	if rule.DurationSeconds > 0 {
		expires := rule.CreatedAt.Add(time.Duration(rule.DurationSeconds) * time.Second)
		rule.ExpiresAt = &expires
	}
	p.IPRules = append(p.IPRules, rule)
	return rule, s.apply(p, func() error { return s.Store.SaveIPRule(rule) })
}

func (s *Server) deleteIP(r *http.Request) (any, error) {
	s.write.Lock()
	defer s.write.Unlock()
	p, err := s.loadPolicy()
	if err != nil {
		return nil, err
	}
	id := r.PathValue("id")
	i := slices.IndexFunc(p.IPRules, func(v model.IPRule) bool { return v.ID == id })
	if i < 0 {
		return nil, storage.ErrNotFound
	}
	p.IPRules = slices.Delete(p.IPRules, i, i+1)
	return struct{}{}, s.apply(p, func() error { return s.Store.DeleteIPRule(id) })
}

func (s *Server) groups(*http.Request) (any, error) {
	var cfg model.CorazaConfig
	if err := s.Store.Engine("coraza", &cfg); err != nil {
		return nil, err
	}
	groups, err := s.Store.Groups()
	return map[string]any{"paranoia_level": cfg.ParanoiaLevel, "anomaly_threshold": cfg.AnomalyThreshold, "groups": coraza.GroupCounts(groups)}, err
}

func (s *Server) changeGroup(r *http.Request) (any, error) {
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if req.Enabled == nil {
		return nil, bad("enabled required")
	}
	s.write.Lock()
	defer s.write.Unlock()
	p, err := s.loadPolicy()
	if err != nil {
		return nil, err
	}
	id := r.PathValue("id")
	i := slices.IndexFunc(p.Groups, func(g model.CorazaGroup) bool { return g.ID == id })
	if i < 0 {
		return nil, storage.ErrNotFound
	}
	p.Groups[i].Enabled = *req.Enabled
	return p.Groups[i], s.apply(p, func() error { return s.Store.SaveGroup(p.Groups[i]) })
}

func (s *Server) checkRuleTarget(name, siteID string) error {
	if strings.TrimSpace(name) == "" {
		return bad("name required")
	}
	if siteID == "" || siteID == "*" {
		return nil
	}
	sites, err := s.Store.Sites()
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(sites, func(site model.Site) bool { return site.ID == siteID }) {
		return bad("unknown site_id")
	}
	return nil
}

func (s *Server) changeCustom(r *http.Request) (any, error) {
	s.write.Lock()
	defer s.write.Unlock()
	p, err := s.loadPolicy()
	if err != nil {
		return nil, err
	}
	idx := -1
	rule := model.CustomRule{ID: model.NewID("custom"), Enabled: true, Logic: "AND", Action: "block", StatusCode: 403}
	if r.Method != http.MethodPost {
		id := r.PathValue("id")
		idx = slices.IndexFunc(p.CustomRules, func(v model.CustomRule) bool { return v.ID == id })
		if idx < 0 {
			return nil, storage.ErrNotFound
		}
		if r.Method == http.MethodDelete {
			p.CustomRules = slices.Delete(p.CustomRules, idx, idx+1)
			return struct{}{}, s.apply(p, func() error { return s.Store.DeleteCustomRule(id) })
		}
		rule = p.CustomRules[idx]
	}
	id := rule.ID
	if err = decode(r, &rule); err != nil {
		return nil, err
	}
	// Only the event whitelist endpoint can allocate a whitelist-* ID.
	rule.ID = id
	return s.saveCustom(p, rule, idx)
}

// saveCustom is shared by the editor and event-scoped path exemptions. The
// caller holds write and supplies the server-assigned ID for new rules.
func (s *Server) saveCustom(p model.Policy, rule model.CustomRule, idx int) (any, error) {
	if err := s.checkRuleTarget(rule.Name, rule.SiteID); err != nil {
		return nil, err
	}
	if rule.StatusCode == 0 {
		rule.StatusCode = 403
	}
	if err := engine.ValidateCustom(rule); err != nil {
		return nil, bad(err.Error())
	}
	for _, b := range rule.ExcludedBindings {
		if !slices.ContainsFunc(p.Sites, func(site model.Site) bool {
			return site.ID == b.SiteID && site.Stream == nil && slices.Contains(site.Domains, b.Domain)
		}) {
			return nil, bad("排除项与当前站点绑定不符，请刷新后重新选择")
		}
	}
	rule.GeneratedSecLang = engine.SecLang(rule)
	if idx < 0 {
		p.CustomRules = append(p.CustomRules, rule)
	} else {
		p.CustomRules[idx] = rule
	}
	return rule, s.apply(p, func() error { return s.Store.SaveCustomRule(rule) })
}

func (s *Server) changeCC(r *http.Request) (any, error) {
	s.write.Lock()
	defer s.write.Unlock()
	p, err := s.loadPolicy()
	if err != nil {
		return nil, err
	}
	idx := -1
	rule := model.CCRule{ID: model.NewID("cc"), Enabled: true, Action: "block", BanSeconds: 300}
	if r.Method != http.MethodPost {
		id := r.PathValue("id")
		idx = slices.IndexFunc(p.CCRules, func(v model.CCRule) bool { return v.ID == id })
		if idx < 0 {
			return nil, storage.ErrNotFound
		}
		if r.Method == http.MethodDelete {
			p.CCRules = slices.Delete(p.CCRules, idx, idx+1)
			return struct{}{}, s.apply(p, func() error { return s.Store.DeleteCCRule(id) })
		}
		rule = p.CCRules[idx]
	}
	id := rule.ID
	if err = decode(r, &rule); err != nil {
		return nil, err
	}
	rule.ID = id
	if rule.KeyType == "" {
		rule.KeyType = "ip"
	}
	if err = s.checkRuleTarget(rule.Name, rule.SiteID); err != nil {
		return nil, err
	}
	if idx < 0 {
		p.CCRules = append(p.CCRules, rule)
	} else {
		p.CCRules[idx] = rule
	}
	return rule, s.apply(p, func() error { return s.Store.SaveCCRule(rule) })
}
