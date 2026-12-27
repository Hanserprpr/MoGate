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
	entries, n := s.pipeline.Endpoints(q.Get("site_id"), q.Get("q"), shadow)
	return map[string]any{"items": entries, "total": len(entries), "shadow_count": n}, nil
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
