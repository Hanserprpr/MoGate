package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"mogate/internal/model"
	"mogate/internal/proxy"
	"mogate/internal/storage"
)

// This is a node endpoint, not a console operation. Only the authenticated
// node owns the new sites. No request body, key, site or conflicting owner
// belongs in the response or audit entry.
func (s *Server) fleetImportNginx(r *http.Request, node model.FleetNode) (any, error) {
	// Check the item limit before allocating full Site objects. A short
	// JSON object can expand to a large Go struct. Never interpret a missing
	// dry_run flag as authorization to commit.
	var body struct {
		Sites  []json.RawMessage `json:"sites"`
		DryRun *bool             `json:"dry_run"`
	}
	if r.ContentLength > model.FleetImportMaxBytes {
		return nil, &clientError{http.StatusRequestEntityTooLarge, "Nginx 导入请求过大"}
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.DryRun == nil || body.Sites == nil {
		return nil, bad("缺少 dry_run 或 sites")
	}
	if len(body.Sites) > model.FleetImportMaxSites || len(body.Sites) == 0 && !*body.DryRun {
		return nil, bad(fmt.Sprintf("每次需导入 1 至 %d 个站点", model.FleetImportMaxSites))
	}
	in := model.FleetImportRequest{DryRun: *body.DryRun}
	for i, raw := range body.Sites {
		var src model.Site
		if json.Unmarshal(raw, &src) != nil {
			return nil, bad(fmt.Sprintf("站点 %d 格式无效", i+1))
		}
		if src.NodeID != "" && src.NodeID != node.ID || src.Enabled {
			return nil, &clientError{http.StatusForbidden, "受管节点只能为本节点提交禁用站点"}
		}
		site, ok := fleetImportSite(src, node.ID, in.DryRun)
		if !ok {
			return nil, bad(fmt.Sprintf("站点 %d 的配置无效，请在节点核对监听、路由及证书", i+1))
		}
		in.Sites = append(in.Sites, site)
	}

	// Serialize against console edits, node removal and snapshot generation.
	// The sites are disabled and remote, so there is no local listener, file,
	// ACME account or policy engine to configure on the hub.
	s.write.Lock()
	defer s.write.Unlock()
	result, err := s.Store.ImportFleetSites(node.ID, in, s.proxy.ClientIP(r))
	switch {
	case errors.Is(err, storage.ErrNotFound):
		return nil, unauthorized
	case errors.Is(err, storage.ErrEmergencyActive):
		return nil, &clientError{http.StatusConflict, storage.ErrEmergencyActive.Error()}
	case errors.Is(err, storage.ErrFleetImportSize):
		return nil, &clientError{http.StatusRequestEntityTooLarge, storage.ErrFleetImportSize.Error()}
	case err != nil:
		return nil, err
	case !in.DryRun && len(result.Conflicts) > 0:
		return nil, &clientError{http.StatusConflict, "目标站点监听冲突，请重新预览"}
	}
	if result.Imported > 0 {
		s.cluster.Load().Notify()
		s.fleetStreams.wake("")
	}
	return result, nil
}

// Allow only fields that the Nginx converter can produce. In particular,
// ignore IDs, runtime state, authentication settings, WAF overrides and
// timestamps supplied by the node. The hub assigns IDs when committing.
func fleetImportSite(src model.Site, nodeID string, dryRun bool) (model.Site, bool) {
	var invalid model.Site
	site := model.Site{
		NodeID: nodeID, Domains: src.Domains, ListenAddresses: src.ListenAddresses,
		ListenPort: src.ListenPort, TLSEnabled: src.TLSEnabled, HTTP3Enabled: src.HTTP3Enabled,
		ForceHTTPS: src.ForceHTTPS, HTTPSPort: src.HTTPSPort, Stream: src.Stream, Web: src.Web,
	}
	if site.ListenPort < 1 || site.ListenPort > 65535 || len(site.Domains) > 1024 ||
		len(site.Domains) == 0 && site.Stream == nil || model.ValidateListenAddresses(site.ListenAddresses) != nil {
		return invalid, false
	}
	if dryRun {
		// The node sends only listener metadata, never PEMs, for preflight.
		if src.KeyPEM != "" || src.CertPEM != "" {
			return invalid, false
		}
		model.NormalizeSite(&site)
		return site, true
	}
	if strings.TrimSpace(src.Name) == "" || len(src.Name) > 256 || len(src.ImportReview) > 17 {
		return invalid, false
	}
	if site.Web != nil {
		origin := site.Web.OriginTLS
		if len(site.Web.Modules) != 0 || site.Web.ClientCAPEM != "" || origin.KeyPEM != "" ||
			origin.CertPEM != "" || origin.CAPEM != "" {
			return invalid, false
		}
		site.Web.OriginTLS.KeyPEMSet = false
	}
	site.Name, site.ImportReview, site.Mode = src.Name, src.ImportReview, src.Mode
	if site.Mode == "" {
		site.Mode = "observe"
	}
	if site.Stream == nil && site.Mode != "observe" && site.Mode != "protect" {
		return invalid, false
	}
	site.CertPEM, site.KeyPEM, site.AutoTLS = src.CertPEM, src.KeyPEM, src.AutoTLS
	if strings.Contains(site.CertPEM, "PRIVATE KEY-----") ||
		(!site.TLSEnabled || site.AutoTLS) && (site.CertPEM != "" || site.KeyPEM != "") {
		return invalid, false
	}
	site.CertStatus = "none"
	site.Upstream, site.Upstreams, site.LBStrategy, site.Routes = src.Upstream, src.Upstreams, src.LBStrategy, src.Routes
	site.Engines = model.Engines{Coraza: true, Semantic: true, CC: true}
	site.WaitingRoom = model.DefaultWaitingRoom()
	site.DynamicEncrypt = model.DefaultDynamicEncrypt()
	model.NormalizeSite(&site)
	// ValidateSite checks manual certificate/key pairs and compiles routes
	// without opening the node's static roots or contacting its upstreams.
	return site, validateFeatures(site) == nil && proxy.ValidateSite(site) == nil
}
