package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"

	"mogate/internal/engine/apishield"
	"mogate/internal/model"
)

func (s *Server) endpoints(r *http.Request) (any, error) {
	q := r.URL.Query()
	shadow := false
	if v := q.Get("shadow_only"); v != "" {
		var err error
		shadow, err = strconv.ParseBool(v)
		if err != nil {
			return nil, bad("invalid shadow_only")
		}
	}
	var sites []model.Site
	var err error
	if id := q.Get("site_id"); id != "" {
		var site model.Site
		site, err = s.Store.Site(id)
		sites = []model.Site{site}
	} else {
		sites, err = s.Store.Sites()
	}
	if err != nil {
		return nil, err
	}
	type key struct{ site, method, path string }
	merged := map[key]apishield.Endpoint{}
	add := func(site model.Site, e apishield.Endpoint) {
		k := key{site.ID, e.Method, e.PathTemplate}
		prev := merged[k]
		e.SiteID, e.SiteName = site.ID, site.Name
		e.Requests += prev.Requests
		e.Blocked += prev.Blocked
		if prev.LastSeen.After(e.LastSeen) {
			e.LastSeen, e.LastStatus = prev.LastSeen, prev.LastStatus
		}
		merged[k] = e
	}
	state := "ready"
	var expected, ready int
	var limited bool
	var nodes []model.FleetNode
	for _, site := range sites {
		if site.Stream != nil {
			continue
		}
		if isLocalSite(site) {
			rows, _ := s.pipeline.Endpoints(site.ID, "", false)
			for _, e := range rows {
				add(site, e)
			}
			expected++
			ready++
		}
		var targets []string
		if site.NodeID == "*" {
			if nodes == nil {
				nodes, err = s.Store.FleetNodes()
				if err != nil {
					return nil, err
				}
			}
			for _, node := range nodes {
				targets = append(targets, node.ID)
			}
		} else if !isLocalSite(site) {
			targets = []string{site.NodeID}
		}
		for _, target := range targets {
			expected++
			instance := site
			instance.NodeID = target
			res, err := s.remoteRuntime(instance, model.FleetRuntimeQuery{SiteID: site.ID, Collection: model.RuntimeInventory}, false)
			if err != nil {
				return nil, err
			}
			v := res.(runtimeView)
			if v.collection == nil {
				if state == "ready" || state == "pending" {
					state = v.Remote.State
				}
				continue
			}
			ready++
			limited = limited || v.collection.Limited
			for _, e := range v.collection.Inventory {
				add(site, apishield.Endpoint{Method: e.Method, PathTemplate: e.Path, Requests: e.Requests, Blocked: e.Blocked, LastStatus: e.Status, LastSeen: e.Seen})
			}
		}
	}
	if limited || ready > 0 && ready < expected {
		state = "partial"
	}
	entries := make([]apishield.Endpoint, 0, len(merged))
	for _, e := range merged {
		entries = append(entries, e)
	}
	entries, n := s.pipeline.FilterEndpoints(entries, q.Get("q"), shadow)
	out := map[string]any{"items": entries, "state": state, "reporting_nodes": ready, "total_nodes": expected, "limited": limited}
	if ready > 0 || expected == 0 {
		out["total"], out["shadow_count"] = len(entries), n
	}
	return out, nil
}

func (s *Server) schema(r *http.Request) (any, error) {
	id := r.PathValue("id")
	s.write.Lock()
	defer s.write.Unlock()
	if _, err := s.Store.Site(id); err != nil {
		return nil, err
	}
	p, err := s.loadPolicy()
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(p.Schemas, func(v model.APISchema) bool { return v.SiteID == id })
	schema := model.APISchema{SiteID: id, Action: "block", Routes: []model.APIRoute{}}
	if i >= 0 {
		schema = p.Schemas[i]
	}
	if r.Method == "GET" {
		return schema, nil
	}
	var body json.RawMessage
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil {
		return nil, bad("invalid schema")
	}
	if fields["openapi"] != nil {
		schema.RawSpec = string(body)
	} else {
		if fields["routes"] != nil && fields["raw_spec"] == nil {
			schema.RawSpec = ""
		}
		if json.Unmarshal(body, &schema) != nil {
			return nil, bad("invalid schema")
		}
	}
	schema.SiteID = id
	if err := apishield.Parse(&schema); err != nil {
		return nil, bad(err.Error())
	}
	if i < 0 {
		p.Schemas = append(p.Schemas, schema)
	} else {
		p.Schemas[i] = schema
	}
	return schema, s.apply(p, func() error { return s.Store.SaveSchema(schema) })
}
