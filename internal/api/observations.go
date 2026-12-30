package api

import (
	"context"
	"slices"
	"time"

	"mogate/internal/model"
	"mogate/internal/proxy"
)

func (s *Server) FleetObservations() *model.FleetObservations {
	if s.fleetManaged.Load() == nil || s.fleetApplied.Load() == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	cs := s.pipeline.CrowdSecStatus()
	return &model.FleetObservations{Sites: s.proxy.SiteObservations(ctx), Engines: &model.EngineObservation{
		CrowdSec: cs.Status, LastSync: cs.LastSync, FeedbackLost: s.pipeline.FeedbackLost(),
		OpenAppSec: s.pipeline.OpenAppSecStatus(), CorazaRules: s.pipeline.CorazaRuleCount(),
	}}
}

type observationSample struct {
	revision int64
	at       time.Time
	data     *model.FleetObservations
}

// Replace, never accumulate. The authenticated node, current assignment and
// applied revision determine which records can be displayed.
func (s *Server) recordObservations(n model.FleetNode, hb model.FleetHeartbeatRequest, now time.Time) {
	o := hb.Observations
	if o != nil {
		if len(o.Sites) > 1024 || n.DesiredRevision != hb.AppliedRevision {
			o = &model.FleetObservations{}
		}
		for id, v := range o.Sites {
			if len(id) > 512 || len(v.Probes) > 4096 {
				delete(o.Sites, id)
				continue
			}
			for _, p := range v.Probes {
				if p.LatencyMS < 0 || p.LatencyMS > 86400000 {
					v.Probes = nil
					break
				}
			}
			if c := v.Certificate; c != nil {
				_, err := time.Parse(time.RFC3339, c.ExpiresAt)
				if !slices.Contains([]string{"active", "none", "issuing", "error"}, c.Status) ||
					len(c.Issuer) > 512 || (c.Status == "active" || c.ExpiresAt != "") && err != nil {
					v.Certificate = nil
				}
			}
			o.Sites[id] = v
		}
		if e := o.Engines; e != nil && (!slices.Contains([]string{"disabled", "running", "degraded"}, e.CrowdSec) ||
			!slices.Contains([]string{"disabled", "running", "standby"}, e.OpenAppSec) || e.CorazaRules < 0 || e.CorazaRules > 10000000 || e.FeedbackLost > 1<<53) {
			o.Engines = nil
		}
	}
	s.observations.Store(n.ID, observationSample{hb.AppliedRevision, now, o})
}

func nodeSampleState(n model.FleetNode, now time.Time) string {
	if n.LastSeenAt == nil || now.Sub(*n.LastSeenAt) > 45*time.Second {
		return "offline"
	}
	if n.AppliedRevision <= 0 || n.AppliedRevision != n.DesiredRevision || n.SyncRequested || now.Sub(*n.LastSeenAt) > 25*time.Second {
		return "stale"
	}
	return "ready"
}

func (s *Server) observation(n model.FleetNode, now time.Time) (*model.FleetObservations, string) {
	if state := nodeSampleState(n, now); state != "ready" {
		return nil, state
	}
	val, ok := s.observations.Load(n.ID)
	if !ok {
		return nil, "pending"
	}
	sample := val.(observationSample)
	if sample.revision != n.DesiredRevision || now.Sub(sample.at) > 25*time.Second {
		return nil, "stale"
	}
	if sample.data == nil {
		return nil, "unsupported"
	}
	return sample.data, "ready"
}

type observationView struct {
	server  *Server
	sources map[string]*model.FleetObservations
	failed  bool
}

func (v *observationView) sourcesFor(site model.Site, target string) (local bool, remote []model.SiteObservation) {
	scope := site.NodeID
	if scope == "*" && target != "" {
		scope = target
	}
	if scope == "" || scope == "local" {
		return true, nil
	}
	if v.sources == nil {
		v.sources = map[string]*model.FleetObservations{}
		nodes, err := v.server.Store.FleetNodes()
		v.failed = err != nil
		now := time.Now()
		for _, n := range nodes {
			v.sources[n.ID], _ = v.server.observation(n, now)
		}
	}
	get := func(o *model.FleetObservations) model.SiteObservation {
		if o != nil {
			return o.Sites[site.ID]
		}
		return model.SiteObservation{}
	}
	if scope != "*" {
		return false, []model.SiteObservation{get(v.sources[scope])}
	}
	if v.failed {
		return true, []model.SiteObservation{{}}
	}
	for _, o := range v.sources {
		remote = append(remote, get(o))
	}
	return true, remote
}

func (v *observationView) certificate(ctx context.Context, site model.Site, target string) proxy.CertStatus {
	if !site.AutoTLS || !site.Enabled {
		if site.AutoTLS && !isLocalSite(site) {
			return proxy.CertStatus{AutoTLS: true, Status: "unavailable"}
		}
		return v.server.proxy.CertStatus(ctx, site)
	}
	local, sources := v.sourcesFor(site, target)
	out := proxy.CertStatus{AutoTLS: true}
	if local {
		out = v.server.proxy.CertStatus(ctx, site)
	}
	// Independent ACME caches: surface failures and the nearest known expiry.
	rank := map[string]int{"active": 1, "none": 2, "issuing": 3, "error": 4}
	missing := false
	expiry, _ := time.Parse(time.RFC3339, out.ExpiresAt)
	for _, o := range sources {
		c := o.Certificate
		if c == nil {
			missing = true
			continue
		}
		if rank[c.Status] > rank[out.Status] {
			out.Status = c.Status
		}
		if at, err := time.Parse(time.RFC3339, c.ExpiresAt); err == nil && (expiry.IsZero() || at.Before(expiry)) {
			expiry = at
			out.Issuer, out.ExpiresAt = c.Issuer, at.UTC().Format(time.RFC3339)
		}
	}
	if !expiry.IsZero() {
		days := v.server.serviceSettings().CertExpiryAlertDays
		if days <= 0 {
			days = 14
		}
		out.ExpiringSoon = !expiry.After(time.Now().AddDate(0, 0, days))
	}
	if out.Status == "" {
		out.Status = "unavailable"
	} else if missing && out.Status != "error" {
		out.Status = "partial"
	}
	return out
}

func (v *observationView) health(site *model.Site, target string) {
	if !site.HealthCheck.Enabled || site.Stream != nil {
		return
	}
	local, sources := v.sourcesFor(*site, target)
	if local {
		site.Upstreams = v.server.proxy.UpstreamStats(*site)
		site.Routes = v.server.proxy.RouteStats(*site)
	}

	var nodes []*model.Upstream
	appendPool := func(pool []model.Upstream) {
		for i := range pool {
			nodes = append(nodes, &pool[i])
		}
	}
	appendPool(site.Upstreams)
	for _, r := range site.Routes {
		appendPool(r.Upstreams)
	}
	if local || !site.Enabled {
		for _, u := range nodes {
			u.Unreported = u.LatencyMS == 0 && u.LastError == ""
		}
	}
	for _, o := range sources {
		if len(o.Probes) != len(nodes) {
			for _, u := range nodes {
				u.Unreported = true
			}
			continue
		}
		for i, p := range o.Probes {
			u := nodes[i]
			if p.Healthy && p.LatencyMS == 0 {
				u.Unreported = true
				continue
			}
			// A broadcast origin is unhealthy if any deployment fails.
			u.Healthy = u.Healthy && p.Healthy
			u.LatencyMS = max(u.LatencyMS, p.LatencyMS)
			if !p.Healthy {
				u.LastError = "远程节点健康检查失败"
			}
		}
	}
}
