package api

import (
	"net/http"
	"net/netip"

	"mogate/internal/engine/geoip"
	"mogate/internal/model"
	"mogate/internal/proxy"
)

func (s *Server) geoLookup(r *http.Request) (any, error) {
	ip, err := netip.ParseAddr(r.URL.Query().Get("ip"))
	if err != nil || ip.Zone() != "" {
		return nil, bad("invalid ip")
	}
	code, name := geoip.Lookup(ip.String())
	return map[string]string{"ip": ip.String(), "country": code, "country_name": name}, nil
}

func (s *Server) geoRule(r *http.Request) (any, error) {
	if r.Method == "GET" {
		var cfg model.GeoRuleConfig
		err := s.Store.Engine("geo", &cfg)
		return cfg, err
	}
	s.write.Lock()
	defer s.write.Unlock()
	p, err := s.loadPolicy()
	if err != nil {
		return nil, err
	}
	if err := decode(r, &p.Geo); err != nil {
		return nil, err
	}
	if p.Geo.Countries == nil {
		p.Geo.Countries = []string{}
	}
	return p.Geo, s.apply(p, func() error { return s.Store.SaveEngine("geo", p.Geo) })
}

func (s *Server) dlpStats(*http.Request) (any, error) {
	return s.proxy.DLPStats(), nil
}

func (s *Server) dlpPreview(r *http.Request) (any, error) {
	site, err := s.Store.Site(r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	input := struct {
		Sample *string         `json:"sample_text"`
		DLP    model.DLPConfig `json:"dlp"`
	}{DLP: site.DLP}
	if err := decode(r, &input); err != nil {
		return nil, err
	}
	if input.Sample == nil || len(*input.Sample) > 2<<20 {
		return nil, bad("sample_text required, at most 2 MiB")
	}
	if input.DLP.Action != "mask" && input.DLP.Action != "block" {
		return nil, bad("invalid dlp.action")
	}
	if kb := input.DLP.MaxBodyKB; kb != 0 && (kb < 64 || kb > 10240) {
		return nil, bad("invalid dlp.max_body_kb (expected 64..10240)")
	}
	types, masked, hits := proxy.PreviewDLP(*input.Sample, input.DLP)
	return map[string]any{"matched_types": types, "masked_text": masked, "hit_count": hits}, nil
}
