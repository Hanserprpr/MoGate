package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"mogate/internal/engine/coraza"
	"mogate/internal/engine/geoip"
	"mogate/internal/engine/openappsec"
	"mogate/internal/engine/semantic"
	"mogate/internal/model"
)

func (s *Server) engineConfig(name string) endpoint {
	return func(r *http.Request) (any, error) {
		s.write.Lock()
		defer s.write.Unlock()
		p, err := s.loadPolicy()
		if err != nil {
			return nil, err
		}
		previous := p.CrowdSec
		var dst any
		switch name {
		case "semantic":
			dst = &p.Semantic
		case "coraza":
			dst = &p.Coraza
		case "crowdsec":
			// Decode the key separately from the persisted value. A redacted
			// form may leave it blank. Never carry a secret to another LAPI.
			p.CrowdSec.APIKey = ""
			dst = &p.CrowdSec
		case "openappsec":
			return s.updateOpenAppSec(r, p)
		default:
			return nil, bad("unknown engine")
		}
		if err := decode(r, dst); err != nil {
			return nil, err
		}
		if name == "crowdsec" && p.CrowdSec.APIKey == "" && previous.APIKey != "" {
			if strings.TrimRight(previous.LAPIURL, "/") != strings.TrimRight(p.CrowdSec.LAPIURL, "/") {
				return nil, bad("provide a new api_key when changing lapi_url")
			}
			p.CrowdSec.APIKey = previous.APIKey
		}
		if (name == "coraza" || name == "semantic") && !p.Coraza.Enabled && !p.Semantic.Enabled {
			return nil, bad("请至少保持 Coraza 或墨关语义引擎之一处于启用状态")
		}
		// loadPolicy may have skipped emergency overrides before decoding the toggle.
		if name == "coraza" && !p.Coraza.Enabled {
			state, err := s.Store.EmergencyStatus()
			if err != nil {
				return nil, err
			}
			p.EmergencySites = state.SiteIDs
		}
		if err = s.apply(p, func() error { return s.Store.SaveEngine(name, dst) }); err != nil {
			return nil, err
		}
		p.CrowdSec.APIKey = ""
		return dst, nil
	}
}

func (s *Server) updateOpenAppSec(r *http.Request, p model.Policy) (any, error) {
	// Shadow the stored credential so blank fields from a redacted form
	// cannot overwrite it. Never persist or return the clear_token command.
	input := struct {
		*model.OpenAppSecConfig
		AgentToken string `json:"agent_token"`
		ClearToken bool   `json:"clear_token"`
	}{OpenAppSecConfig: &p.OpenAppSec}
	if err := decode(r, &input); err != nil {
		return nil, err
	}
	p.OpenAppSec.UpdateToken(input.AgentToken, input.ClearToken)
	if err := s.apply(p, func() error { return s.Store.SaveEngine("openappsec", p.OpenAppSec) }); err != nil {
		return nil, err
	}
	p.OpenAppSec.AgentToken = ""
	return p.OpenAppSec, nil
}

func (s *Server) ingest(r *http.Request) (any, error) {
	e, err := s.pipeline.Ingest(r)
	switch {
	case errors.Is(err, openappsec.ErrFiltered):
		return map[string]bool{"ignored": true}, nil
	case errors.Is(err, openappsec.ErrDisabled):
		return nil, &clientError{http.StatusConflict, err.Error()}
	case err != nil:
		return nil, bad(err.Error())
	}
	if e.Country == "" {
		e.Country, _ = geoip.Lookup(e.ClientIP)
	}
	if !s.publish(&e, true) {
		return nil, &clientError{503, "event queue full"}
	}
	return e.Summary(), nil
}

func (s *Server) engines(*http.Request) (any, error) {
	p, err := s.loadPolicy()
	if err != nil {
		return nil, err
	}
	stats, err := s.Store.EngineStats(time.Now().Add(-24 * time.Hour))
	if err != nil {
		return nil, err
	}
	p.CrowdSec.APIKey = ""
	p.OpenAppSec.AgentToken = ""
	// Include an explicit zero for disabled CRS, but omit rule_count for other engines.
	type nodeStatus struct {
		ID           string     `json:"id"`
		Name         string     `json:"name"`
		State        string     `json:"state"`
		Status       string     `json:"status,omitempty"`
		FeedbackLost uint64     `json:"feedback_lost,omitempty"`
		LastSync     *time.Time `json:"last_sync,omitempty"`
		Rules        int        `json:"rule_count,omitempty"`
	}
	type engineStatus struct {
		FleetManaged bool         `json:"fleet_managed,omitempty"`
		Nodes        []nodeStatus `json:"nodes,omitempty"`
		model.EngineStatus
		RuleCount *int `json:"rule_count,omitempty"`
	}
	result := make(map[string]engineStatus)
	add := func(name, label, status string, enabled bool, config, state any) {
		if !enabled {
			status = "disabled"
		}
		// Estimate retained configuration size without attributing shared heap to a plugin.
		data, _ := json.Marshal([]any{config, state})
		stat := stats[name]
		result[name] = engineStatus{EngineStatus: model.EngineStatus{ID: name, Name: label, Status: status, Enabled: enabled, Version: "1.0.0",
			MemoryMB: float64(len(data)) / (1 << 20), Config: config, Hits24h: stat.Hits24h, AvgLatencyMS: stat.AvgLatencyMS}}
	}
	add("coraza", "Coraza WAF", "running", p.Coraza.Enabled, p.Coraza, p.Groups)
	crs := result["coraza"]
	crs.Version = coraza.Version()
	crs.GroupCount = len(p.Groups)
	enabled := 0
	for _, g := range p.Groups {
		if g.Enabled {
			enabled++
		}
	}
	crs.EnabledGroupCount = &enabled
	count := 0
	if crs.Enabled {
		count = s.pipeline.CorazaRuleCount()
	}
	crs.RuleCount = &count
	result["coraza"] = crs

	add("semantic", "墨关语义引擎", "running", p.Semantic.Enabled, p.Semantic, nil)
	sem := result["semantic"]
	sem.Version = semantic.Version()
	result["semantic"] = sem

	health := s.pipeline.CrowdSecStatus()
	if s.fleetManaged.Load() != nil {
		p.CrowdSec = model.CrowdSecConfig{Enabled: health.Status != "disabled"}
	}
	add("crowdsec", "CrowdSec", health.Status, p.CrowdSec.Enabled, p.CrowdSec, nil)
	cs := result["crowdsec"]
	cs.Version = "CrowdSec LAPI v1"
	if s.fleetManaged.Load() != nil {
		cs.FleetManaged = true
		cs.Version = "CrowdSec · Fleet"
	}
	if !health.LastSync.IsZero() {
		cs.LastSync = &health.LastSync
	}
	cs.LastError, cs.FeedbackLost = health.LastError, s.pipeline.FeedbackLost()
	result["crowdsec"] = cs
	add("openappsec", "open-appsec", s.pipeline.OpenAppSecStatus(), p.OpenAppSec.Enabled, p.OpenAppSec, nil)
	add("cc", "CC 防护", "running", p.CC.Enabled, p.CC, p.CCRules)
	nodes, err := s.Store.FleetNodes()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	for _, n := range nodes {
		obs, state := s.observation(n, now)
		if state == "ready" && obs.Engines == nil {
			state = "pending"
		}
		for _, name := range []string{"crowdsec", "openappsec", "coraza"} {
			e := result[name]
			row := nodeStatus{ID: n.ID, Name: n.Name, State: state}
			if state == "ready" {
				sample := obs.Engines
				switch name {
				case "crowdsec":
					row.Status, row.FeedbackLost = sample.CrowdSec, sample.FeedbackLost
					if !sample.LastSync.IsZero() {
						row.LastSync = &sample.LastSync
					}
				case "openappsec":
					row.Status = sample.OpenAppSec
				case "coraza":
					row.Rules = sample.CorazaRules
					row.Status = "disabled"
					if e.Enabled {
						row.Status = "running"
					}
				}
			}
			e.Nodes = append(e.Nodes, row)
			result[name] = e
		}
	}
	return result, nil
}
