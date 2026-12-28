package api

import (
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"mogate/internal/model"
)

func (s *Server) events(r *http.Request) (any, error) {
	q := r.URL.Query()
	f := model.EventFilter{
		Page: 1, PageSize: 20,
		Engine: q.Get("engine"), AttackType: q.Get("attack_type"), Action: q.Get("action"),
		IP: q.Get("ip"), SiteID: q.Get("site_id"), NodeID: q.Get("node_id"), Q: q.Get("q"),
	}
	for key, dst := range map[string]*int{"page": &f.Page, "page_size": &f.PageSize} {
		if raw := q.Get(key); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 {
				return nil, bad("invalid " + key)
			}
			*dst = n
		}
	}
	for key, dst := range map[string]*time.Time{"start": &f.Start, "end": &f.End} {
		if raw := q.Get(key); raw != "" {
			t, err := time.Parse(time.RFC3339Nano, raw)
			if err != nil || !time.Unix(0, t.UnixNano()).Equal(t) {
				return nil, bad("invalid " + key + " timestamp")
			}
			*dst = t
		}
	}
	if !f.End.IsZero() && f.Start.After(f.End) {
		return nil, bad("start must not exceed end")
	}
	if err := s.Store.Flush(); err != nil {
		return nil, err
	}
	page, err := s.Store.Events(f)
	if err != nil {
		return nil, err
	}
	items := make([]model.AttackSummary, len(page.Items))
	for i, e := range page.Items {
		items[i] = e.Summary()
	}
	return map[string]any{"items": items, "total": page.Total, "page": page.Page, "page_size": page.PageSize}, nil
}

func (s *Server) event(r *http.Request) (any, error) {
	return s.Store.Event(r.PathValue("id"))
}

// Event actions target only the individual address recorded by the data plane.
// Never interpret an externally ingested client_ip as a network or wildcard.
func (s *Server) eventIP(e model.AttackEvent, list, reason string, duration int) (model.IPRule, error) {
	ip, err := netip.ParseAddr(e.ClientIP)
	if err != nil || ip.Zone() != "" {
		return model.IPRule{}, bad("event has no valid client_ip")
	}
	return s.addIP(model.IPRule{IPCIDR: ip.Unmap().String(), ListType: list, Reason: reason, DurationSeconds: duration}, "event")
}

func (s *Server) ban(r *http.Request) (any, error) {
	req := model.BanRequest{DurationSeconds: -1}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if req.DurationSeconds == 0 {
		if err := confirmPermanent(r, req.ConfirmPermanent); err != nil {
			return nil, err
		}
	}
	if req.DurationSeconds < 0 {
		return nil, bad("duration_seconds must be nonnegative")
	}
	event, err := s.Store.Event(r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	return s.eventIP(event, "blacklist", req.Reason, req.DurationSeconds)
}

func (s *Server) whitelist(r *http.Request) (any, error) {
	var req model.WhitelistRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	event, err := s.Store.Event(r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	var id string
	switch req.Scope {
	case "ip":
		rule, err := s.eventIP(event, "whitelist", req.Note, 0)
		if err != nil {
			return nil, err
		}
		id = rule.ID
	case "path", "rule_path":
		id, err = s.whitelistPath(event, req)
		if err != nil {
			return nil, err
		}
	default:
		return nil, bad("invalid whitelist scope")
	}
	return map[string]string{"rule_id": id, "message": "已加白并热重载生效"}, nil
}

func (s *Server) whitelistPath(e model.AttackEvent, req model.WhitelistRequest) (string, error) {
	// Compare the decoded URL.Path just as Inspect does, independently of query
	// values. Never broaden an exception if the path snapshot may be truncated.
	raw, _, _ := strings.Cut(e.URI, "?")
	path, err := url.PathUnescape(raw)
	if err != nil || !strings.HasPrefix(path, "/") || len(raw) >= 8192 || e.SiteID == "" || e.SiteID == "*" {
		return "", bad("event has no complete site-specific path")
	}
	rule := model.CustomRule{
		ID: model.NewID("whitelist"), Name: strings.TrimSpace(req.Note), Enabled: true, SiteID: e.SiteID,
		Logic: "AND", Action: "allow", Conditions: []model.Condition{{Field: "uri", Operator: "eq", Value: path}},
	}
	if rule.Name == "" {
		rule.Name = "事件加白 " + e.ID
	}
	if req.Scope == "rule_path" {
		if e.RuleID == "" {
			return "", bad("event has no rule_id")
		}
		rule.Conditions = append(rule.Conditions, model.Condition{Field: "rule_id", Key: e.Engine, Operator: "eq", Value: e.RuleID})
	}
	s.write.Lock()
	defer s.write.Unlock()
	p, err := s.loadPolicy()
	if err != nil {
		return "", err
	}
	_, err = s.saveCustom(p, rule, -1)
	return rule.ID, err
}
