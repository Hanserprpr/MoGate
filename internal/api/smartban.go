package api

import (
	"cmp"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"mogate/internal/engine/ipfilter"
	"mogate/internal/engine/smartban"
	"mogate/internal/model"
)

type networkReport struct {
	at    time.Time
	items []model.SmartNetwork
}

// Called under fleetBans.mu. Never accept a prefix or permanent decision
// from an agent. Network counts are advisory, scoped to a reporting node.
func (s *Server) syncSmart(node string, in *model.SmartPage, now time.Time) (*model.SmartPage, error) {
	sites, err := s.Store.SmartSites()
	if err != nil {
		return nil, err
	}
	allowed := map[string]bool{}
	for _, site := range sites {
		if assignedTo(site, node) {
			allowed[site.ID] = true
		}
	}
	if err = s.pipeline.Smart.Merge(in.Items, allowed); err != nil {
		return nil, err
	}
	var nets []model.SmartNetwork
	for _, v := range in.Networks[:min(512, len(in.Networks))] {
		p, err := netip.ParsePrefix(v.Prefix)
		if err != nil || p.Addr().Is4In6() || p != p.Masked() || !allowed[v.SiteID] {
			continue
		}
		if p.Addr().Is4() && (p.Bits() != 24 || v.Addresses > 256) || p.Addr().Is6() && p.Bits() != 64 {
			continue
		}
		if v.Addresses < 5 || v.Addresses > 16384 || v.Requests < 0 || v.Requests > 1<<50 || v.Malicious < 0 || v.Malicious > v.Requests {
			continue
		}
		v.NodeID = node
		v.Prefix = p.String()
		v.Review = v.Eligible()
		nets = append(nets, v)
	}
	if s.fleetBans.networks == nil {
		s.fleetBans.networks = map[string]networkReport{}
	}
	s.fleetBans.networks[node] = networkReport{now, nets}
	return s.pipeline.Smart.Page(in.Cursor, allowed), nil
}

func (s *Server) smartNetworks() []model.SmartNetwork {
	nets := s.pipeline.Smart.Networks()
	s.fleetBans.mu.Lock()
	defer s.fleetBans.mu.Unlock()
	for _, report := range s.fleetBans.networks {
		if time.Since(report.at) < time.Minute {
			nets = append(nets, report.items...)
		}
	}
	slices.SortFunc(nets, func(a, b model.SmartNetwork) int {
		return cmp.Or(cmp.Compare(b.Addresses, a.Addresses), cmp.Compare(a.Prefix, b.Prefix), cmp.Compare(a.NodeID, b.NodeID))
	})
	return nets
}

func (s *Server) smartBans(r *http.Request) (any, error) {
	rows := s.pipeline.Smart.Rows()
	slices.SortFunc(rows, func(a, b model.SmartBan) int {
		return cmp.Or(cmp.Compare(b.Changed, a.Changed), cmp.Compare(a.IP, b.IP))
	})
	rules, err := s.Store.IPRules()
	if err != nil {
		return nil, err
	}
	var filter ipfilter.Filter
	if err = filter.Reload(rules); err != nil {
		return nil, err
	}
	out := make([]smartRow, len(rows))
	for i, b := range rows {
		out[i].SmartBan = b
		if rule, ok := filter.MatchSite(b.SiteID, b.IP); ok {
			out[i].Override = rule.ListType
			if rule.ListType == "blacklist" && rule.ExpiresAt == nil {
				out[i].Override = "permanent"
			}
		}
	}
	nets := s.smartNetworks()
	for i, n := range nets {
		if !n.Review {
			continue
		}
		nets[i].Review = !slices.ContainsFunc(rules, func(r model.IPRule) bool {
			return r.SiteID == n.SiteID && r.IPCIDR == n.Prefix && r.ListType == "blacklist" && (r.ExpiresAt == nil || r.ExpiresAt.After(time.Now()))
		})
	}
	return map[string]any{"items": out, "networks": nets, "recurring": smartban.Recurring(rows), "managed": s.fleetManaged.Load() != nil}, nil
}

type smartAction struct {
	SiteID  string `json:"site_id"`
	Address string `json:"address"`
	Changed int64  `json:"changed"`
	Confirm string `json:"confirm"`
	NodeID  string `json:"node_id"`
}

func (s *Server) releaseSmartBan(r *http.Request) (any, error) {
	var req smartAction
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	b, err := s.pipeline.Smart.Release(req.SiteID, req.Address, req.Changed)
	if errors.Is(err, smartban.ErrStale) {
		return nil, &clientError{409, err.Error()}
	}
	return b, err
}

func (s *Server) confirmSmartBan(r *http.Request) (any, error) {
	var req smartAction
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if req.Address == "" || req.Confirm != req.Address {
		return nil, bad("请确认完整 IP 或网段")
	}
	s.write.Lock()
	defer s.write.Unlock()
	p, err := s.loadPolicy()
	if err != nil {
		return nil, err
	}
	idx := slices.IndexFunc(p.Sites, func(v model.Site) bool { return v.ID == req.SiteID && v.SmartBan && v.Mode == "protect" && v.Enabled })
	if idx < 0 {
		return nil, bad("请先启用站点智能封禁和防护模式")
	}
	now := time.Now().UTC()
	rule := model.IPRule{ID: model.NewID("ip"), IPCIDR: req.Address, SiteID: req.SiteID, ListType: "blacklist", Source: "smartban", CreatedAt: now}
	if err := ipfilter.Validate(rule); err != nil {
		return nil, bad(err.Error())
	}
	for _, v := range p.IPRules {
		if v.SiteID == rule.SiteID && v.IPCIDR == rule.IPCIDR && v.ListType == "blacklist" && (v.ExpiresAt == nil || v.ExpiresAt.After(now)) {
			return nil, &clientError{409, "已有生效的黑名单规则"}
		}
	}
	stale := &clientError{409, "建议已失效，请刷新后复核"}
	if _, err := netip.ParseAddr(req.Address); err == nil {
		var filter ipfilter.Filter
		if err = filter.Reload(p.IPRules); err != nil {
			return nil, err
		}
		if _, ok := filter.MatchSite(rule.SiteID, rule.IPCIDR); ok {
			return nil, &clientError{409, "该地址已有生效的手动规则，请先复核 IP 名单"}
		}
		rule.Reason = "智能封禁复核 · 管理员确认永久封禁"
	} else {
		if !slices.ContainsFunc(s.smartNetworks(), func(n model.SmartNetwork) bool {
			return n.SiteID == req.SiteID && n.NodeID == req.NodeID && n.Prefix == req.Address && n.Review && (n.NodeID == "" && isLocalSite(p.Sites[idx]) || n.NodeID != "" && assignedTo(p.Sites[idx], n.NodeID))
		}) {
			return nil, stale
		}
		end := now.Add(30 * time.Minute)
		rule.ExpiresAt = &end
		rule.DurationSeconds = 1800
		rule.Reason = "智能封禁复核 · 管理员确认网段临时封禁"
	}
	p.IPRules = append(p.IPRules, rule)
	return rule, s.apply(p, func() error {
		if rule.ExpiresAt != nil {
			return s.Store.SaveIPRule(rule)
		}
		err := s.pipeline.Smart.Promote(req.SiteID, req.Address, req.Changed, func(b model.SmartBan) error { return s.Store.PromoteSmartBan(b, rule) })
		if errors.Is(err, smartban.ErrStale) {
			return stale
		}
		return err
	})
}

type smartRow struct {
	model.SmartBan
	Override string `json:"override,omitempty"`
}

// The dashboard counts a temporary decision only when it actually applies.
// A manual or whitelisted match takes precedence, just as in the pipeline.
func (s *Server) activeSmart(node string) ([]model.SmartBan, error) {
	rows := s.pipeline.Smart.Rows()
	if len(rows) == 0 {
		return nil, nil
	}
	sites, err := s.Store.SmartSites()
	if err != nil {
		return nil, err
	}
	scope := map[string]bool{}
	for _, site := range sites {
		if !site.Enabled || site.Mode != "protect" {
			continue
		}
		scope[site.ID] = node == "*" || (node == "" || node == "local") && isLocalSite(site) || node != "" && node != "local" && assignedTo(site, node)
	}
	rules, err := s.Store.IPRules()
	if err != nil {
		return nil, err
	}
	var filter ipfilter.Filter
	if err = filter.Reload(rules); err != nil {
		return nil, err
	}
	now := time.Now().UnixMilli()
	return slices.DeleteFunc(rows, func(b model.SmartBan) bool {
		if b.Until <= now || !scope[b.SiteID] {
			return true
		}
		_, ok := filter.MatchSite(b.SiteID, b.IP)
		return ok
	}), nil
}
