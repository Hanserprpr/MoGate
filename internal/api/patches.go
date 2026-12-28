package api

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"

	"mogate/internal/engine/coraza"
	"mogate/internal/model"
	"mogate/internal/storage"
)

func (s *Server) presets(r *http.Request) (any, error) {
	if r.Method == "GET" {
		return items(s.Store.Presets())
	}
	var req struct {
		ID      string `json:"id"`
		Enabled *bool  `json:"enabled"`
		SiteID  string `json:"site_id"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if req.Enabled == nil {
		return nil, bad("enabled required")
	}
	if id := r.PathValue("id"); id != "" {
		req.ID = id
	}
	s.write.Lock()
	defer s.write.Unlock()
	p, err := s.loadPolicy()
	if err != nil {
		return nil, err
	}
	if req.ID == model.DiscoursePreset && *req.Enabled && (req.SiteID == "" || req.SiteID == "*" ||
		!slices.ContainsFunc(p.Sites, func(v model.Site) bool { return v.ID == req.SiteID && v.Stream == nil })) {
		return nil, bad("Discourse 预设需要指定一个 HTTP 站点")
	}
	if req.SiteID != "" && !slices.ContainsFunc(p.Sites, func(v model.Site) bool { return v.ID == req.SiteID }) {
		return nil, bad("unknown site_id")
	}
	for i, v := range p.Presets {
		if v.ID == req.ID {
			v.Enabled, v.SiteID = *req.Enabled, req.SiteID
			p.Presets[i] = v
			return v, s.apply(p, func() error { return s.Store.SavePreset(v) })
		}
	}
	return nil, storage.ErrNotFound
}

func (s *Server) patches(r *http.Request) (any, error) {
	patches, err := s.Store.Patches()
	if err != nil {
		return nil, err
	}
	if err = s.Store.Flush(); err != nil {
		return nil, err
	}
	hits, err := s.Store.PatchHits()
	if err != nil {
		return nil, err
	}
	for i, p := range patches {
		ids, _ := coraza.PatchIDs(p.SecLang)
		for _, id := range ids {
			patches[i].Hits24h += hits[id]
		}
	}
	return items(patches, nil)
}

func (s *Server) changePatch(r *http.Request) (any, error) {
	id := r.PathValue("id")
	create := id == ""
	v := model.VirtualPatch{ID: model.NewID("patch"), Severity: "high", Enabled: true}
	if !create {
		patches, err := s.Store.Patches()
		if err != nil {
			return nil, err
		}
		idx := slices.IndexFunc(patches, func(v model.VirtualPatch) bool { return v.ID == id })
		if idx < 0 {
			return nil, storage.ErrNotFound
		}
		v = patches[idx]
	}
	prev := v
	syncURL := r.Method == "POST" && !create
	if r.Method == "DELETE" {
		if v.Builtin {
			return nil, bad("cannot delete builtin patch")
		}
	} else {
		if !syncURL {
			if err := decode(r, &v); err != nil {
				return nil, err
			}
			v.ID, v.Builtin, v.Hits24h = prev.ID, prev.Builtin, 0
			if v.Builtin && (v.SecLang != prev.SecLang || v.SourceURL != "" || v.Name != prev.Name || v.CVE != prev.CVE || v.Severity != prev.Severity) {
				return nil, bad("builtin patches can only be toggled")
			}
		}
		if strings.TrimSpace(v.Name) == "" || len(v.Name) > 256 || len(v.CVE) > 128 {
			return nil, bad("invalid patch name or cve")
		}
		switch v.Severity {
		case "critical", "high", "medium", "low", "info":
		default:
			return nil, bad("invalid severity")
		}
		if syncURL || v.SourceURL != "" && (v.SourceURL != prev.SourceURL || v.SecLang == "") {
			src, err := fetchPatch(r.Context(), s.patchClient, v.SourceURL)
			if err != nil {
				return nil, err
			}
			v.SecLang = src
		}
		v.UpdatedAt = time.Now().UTC()
	}
	// Never hold the configuration mutex during external HTTP I/O.
	s.write.Lock()
	defer s.write.Unlock()
	p, err := s.loadPolicy()
	if err != nil {
		return nil, err
	}
	if create {
		p.Patches = append(p.Patches, v)
	} else {
		i := slices.IndexFunc(p.Patches, func(v model.VirtualPatch) bool { return v.ID == id })
		if i < 0 {
			return nil, storage.ErrNotFound
		}
		if !p.Patches[i].UpdatedAt.Equal(prev.UpdatedAt) {
			return nil, &clientError{409, "patch changed during update"}
		}
		if r.Method == "DELETE" {
			p.Patches = slices.Delete(p.Patches, i, i+1)
			return struct{}{}, s.apply(p, func() error { return s.Store.DeletePatch(id) })
		}
		p.Patches[i] = v
	}
	if err := coraza.ValidatePatches(p.Patches); err != nil {
		return nil, bad(err.Error())
	}
	return v, s.apply(p, func() error { return s.Store.SavePatch(v) })
}

var specialNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("168.63.129.16/32"),
}

func publicDestination(addr string) bool {
	a, err := netip.ParseAddrPort(addr)
	if err != nil {
		return false
	}
	ip := a.Addr().Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" || ip.Is6() && ip.As16()[0]&0xe0 != 0x20 {
		return false
	}
	for _, p := range specialNetworks {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// Control sees the numeric address selected for each socket, after DNS
// resolution. No ambient proxy, redirect, or separate DNS pre-check.
func newPatchClient() *http.Client {
	dialer := &net.Dialer{Control: func(_, addr string, _ syscall.RawConn) error {
		if !publicDestination(addr) {
			return errors.New("non-public patch destination")
		}
		return nil
	}}
	tr := &http.Transport{DialContext: dialer.DialContext, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32 << 10}
	return &http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func fetchPatch(ctx context.Context, client *http.Client, raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 2048 || u.User != nil || u.Hostname() == "" || u.Fragment != "" || u.Scheme != "http" && u.Scheme != "https" {
		return "", bad("invalid patch source URL")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return "", bad("invalid patch source")
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", bad("patch source unreachable or forbidden")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", bad("patch source must return HTTP 200")
	}
	return readPatch(resp.Body)
}

func readPatch(r io.Reader) (string, error) {
	b, err := io.ReadAll(io.LimitReader(r, (64<<10)+1))
	if err != nil || len(b) > 64<<10 {
		return "", bad("invalid patch response or larger than 64 KiB")
	}
	return string(b), nil
}
