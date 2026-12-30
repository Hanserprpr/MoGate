package api

import (
	"math"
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
		Country: q.Get("country"), Method: q.Get("method"), RuleID: q.Get("rule_id"), Path: q.Get("path"),
		JA3: q.Get("ja3_hash"), JA4: q.Get("ja4"), ID: q.Get("id"), Ascending: q.Get("order") == "asc",
		Engine: q.Get("engine"), AttackType: q.Get("attack_type"), Action: q.Get("action"),
		IP: q.Get("ip"), SiteID: q.Get("site_id"), NodeID: q.Get("node_id"), Q: q.Get("q"),
	}
	if strings.Count(f.Engine, ",") > 15 || q.Get("order") != "" && q.Get("order") != "asc" && q.Get("order") != "desc" {
		return nil, bad("invalid engine or order")
	}
	for key, dst := range map[string]*int64{"after": &f.After, "through": &f.Through} {
		if raw := q.Get(key); raw != "" {
			n, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || n < 0 {
				return nil, bad("invalid " + key)
			}
			*dst = n
		}
	}
	if raw := q.Get("status"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 100 || n > 599 {
			return nil, bad("状态码应为 100–599")
		}
		f.Status = n
	}
	if raw := q.Get("min_latency_ms"); raw != "" {
		n, err := strconv.ParseFloat(raw, 64)
		if err != nil || math.IsNaN(n) || math.IsInf(n, 0) || n < 0 {
			return nil, bad("最小耗时应为非负数")
		}
		f.MinLatency = n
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
	var err error
	f.Start, f.End, err = logRange(r)
	if err != nil {
		return nil, err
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
	return map[string]any{"items": items, "total": page.Total, "watermark": page.Watermark, "page": page.Page, "page_size": page.PageSize}, nil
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
	if event.Engine == "botmonitor" {
		return nil, bad("行为观察记录不能直接封禁 IP")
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
	if event.Engine == "botmonitor" {
		return nil, bad("行为观察记录不能创建放行规则")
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

func logRange(r *http.Request) (start, end time.Time, err error) {
	q := r.URL.Query()
	for key, dst := range map[string]*time.Time{"start": &start, "end": &end} {
		if raw := q.Get(key); raw != "" {
			t, err := time.Parse(time.RFC3339Nano, raw)
			if err != nil || !time.Unix(0, t.UnixNano()).Equal(t) {
				return start, end, bad("invalid " + key + " timestamp")
			}
			*dst = t
		}
	}
	if !end.IsZero() && start.After(end) {
		return start, end, bad("start must not exceed end")
	}
	return start, end, nil
}
