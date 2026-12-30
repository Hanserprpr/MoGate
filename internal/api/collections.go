package api

import (
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"mogate/internal/engine/apishield"
	"mogate/internal/model"
)

// Only a normalized path and its counters travel. Site identity and schema
// membership are derived by the hub, never taken from the reporting node.
type endpointSample struct {
	Method   string    `json:"m"`
	Path     string    `json:"p"`
	Requests uint64    `json:"r"`
	Blocked  uint64    `json:"b"`
	Status   int       `json:"s"`
	Seen     time.Time `json:"t"`
}

type collectionReport struct {
	Kind      string           `json:"kind"`
	Inventory []endpointSample `json:"inventory,omitempty"`
	Limited   bool             `json:"limited,omitempty"`
	Decisions []model.Decision `json:"decisions,omitempty"`
	Offset    int              `json:"offset,omitempty"`
	Total     int              `json:"total,omitempty"`
}

func validCollectionQuery(q model.FleetRuntimeQuery) bool {
	if q.Collection == "" {
		return q.SiteID != "" && q.Offset == 0
	}
	if q.Logs || q.Keyword != "" || q.Status != 0 || q.Limit != 0 || q.LogWindow != (model.LogWindow{}) {
		return false
	}
	switch q.Collection {
	case model.RuntimeInventory:
		return q.SiteID != "" && q.Offset == 0
	case model.RuntimeDecisions:
		return q.SiteID == "" && q.Offset >= 0 && q.Offset < model.MaxFleetDecisions && q.Offset%model.DecisionPageSize == 0
	}
	return false
}

func (s *Server) collectRuntime(q model.FleetRuntimeQuery) *collectionReport {
	c := &collectionReport{Kind: q.Collection, Offset: q.Offset}
	if q.Collection == model.RuntimeDecisions {
		rows, total := s.pipeline.DecisionPage(q.Offset)
		c.Total = total
		for _, d := range rows {
			d.ID = fleetClip(d.ID, 128)
			d.Scenario = fleetClip(d.Scenario, 256)
			d.Origin = fleetClip(d.Origin, 128)
			c.Decisions = append(c.Decisions, d)
		}
		return c
	}
	rows, _ := s.pipeline.Endpoints(q.SiteID, "", false)
	for _, e := range rows {
		row := endpointSample{e.Method, e.PathTemplate, e.Requests, e.Blocked, e.LastStatus, e.LastSeen}
		if !row.valid() {
			c.Limited = true
			continue
		}
		c.Inventory = append(c.Inventory, row)
	}
	return c
}

func (e endpointSample) valid() bool {
	return len(e.Method) > 0 && len(e.Method) <= 32 && !strings.ContainsAny(e.Method, " \r\n\t\x00") &&
		strings.HasPrefix(e.Path, "/") && len(e.Path) <= 2048 && !strings.ContainsAny(e.Path, "?#\x00\r\n") &&
		apishield.Normalize(e.Path) == e.Path && e.Requests > 0 && e.Requests <= 1<<53 && e.Blocked <= e.Requests &&
		e.Status >= 100 && e.Status <= 999 && !e.Seen.IsZero() && !e.Seen.After(time.Now().Add(5*time.Minute))
}

func (c *collectionReport) valid(k runtimeKey) bool {
	if c == nil || c.Kind != k.collection || c.Offset != k.offset {
		return false
	}
	if c.Kind == model.RuntimeInventory {
		if len(c.Decisions) > 0 || c.Total != 0 || len(c.Inventory) > apishield.MaxEndpoints {
			return false
		}
		seen := map[model.APIRoute]bool{}
		for _, e := range c.Inventory {
			key := model.APIRoute{Method: e.Method, Path: e.Path}
			if !e.valid() || seen[key] {
				return false
			}
			seen[key] = true
		}
		return true
	}
	if len(c.Inventory) > 0 || c.Limited || c.Total < 0 || c.Total > model.MaxFleetDecisions ||
		len(c.Decisions) != min(model.DecisionPageSize, max(0, c.Total-k.offset)) {
		return false
	}
	for _, d := range c.Decisions {
		_, ipErr := netip.ParseAddr(d.Value)
		_, cidrErr := netip.ParsePrefix(d.Value)
		if ipErr != nil && cidrErr != nil || len(d.Value) > 128 || len(d.ID) > 128 || len(d.Origin) > 128 || len(d.Scenario) > 256 ||
			len(d.Duration) > 128 || d.Type != "ban" && d.Type != "captcha" {
			return false
		}
		if d.Duration != "" {
			if _, err := time.ParseDuration(d.Duration); err != nil {
				return false
			}
		}
	}
	return true
}

func (s *Server) decisions(r *http.Request) (any, error) {
	id := r.URL.Query().Get("node_id")
	if id == "" || id == "local" {
		return items(s.pipeline.Decisions(), nil)
	}
	q := model.FleetRuntimeQuery{Collection: model.RuntimeDecisions}
	if v := r.URL.Query().Get("offset"); v != "" {
		offset, err := strconv.Atoi(v)
		q.Offset = offset
		if err != nil || !validCollectionQuery(q) {
			return nil, bad("invalid offset")
		}
	}
	result, err := s.remoteRuntime(model.Site{NodeID: id}, q, false)
	if err != nil {
		return nil, err
	}
	v := result.(runtimeView)
	out := map[string]any{"remote": v.Remote}
	if c := v.collection; c != nil {
		out["items"], out["total"], out["offset"] = c.Decisions, c.Total, c.Offset
	}
	return out, nil
}
