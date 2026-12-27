package api

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"mogate/internal/model"
	"mogate/internal/nginximport"
	"mogate/internal/proxy"
	"mogate/internal/storage"
)

const (
	nginxPreviewPath   = "/sites/import/nginx/preview"
	nginxScanLocalPath = "/sites/import/nginx/scan-local"
)

// localNginxPaths allows tests to substitute a temporary Nginx directory.
// Production always uses nginximport.DefaultLocalNginxPaths (hardcoded safe dirs).
var localNginxPaths func() []string

// changesPolicy treats POST /sites/... as a mutation unless it ends in
// "-preview". Keep these read-only routes available on managed nodes too.
func (s *Server) registerNginxPreview() {
	for _, route := range []struct {
		path string
		fn   endpoint
	}{
		{nginxPreviewPath, s.previewNginxImport},
		{nginxScanLocalPath, s.scanLocalNginx},
	} {
		fn := s.audited("POST "+route.path, protected("POST", route.path, route.fn))
		s.mux.HandleFunc("POST /api/v1"+route.path, func(w http.ResponseWriter, r *http.Request) {
			data, err := fn(r)
			respond(w, data, err)
		})
	}
}

func (s *Server) annotateNginxPlan(r *http.Request, plan *nginximport.ImportPlan, nodeID string) (*nginximport.ImportPlan, error) {
	sites, err := s.Store.Sites()
	if err != nil {
		return nil, err
	}
	type binding struct {
		domain string
		port   int
	}
	existing := map[binding]string{}
	local := isLocalSite(model.Site{NodeID: nodeID})
	for _, site := range sites {
		if site.NodeID != "*" && nodeID != "*" && site.NodeID != nodeID && !(isLocalSite(site) && local) {
			continue
		}
		for _, domain := range site.Domains {
			existing[binding{strings.ToLower(strings.TrimSpace(domain)), site.ListenPort}] = site.Name
		}
	}
	for i := range plan.Candidates {
		c := &plan.Candidates[i]
		for _, domain := range c.Site.Domains {
			if name, ok := existing[binding{strings.ToLower(domain), c.Site.ListenPort}]; ok {
				c.Conflicts = append(c.Conflicts, fmt.Sprintf("域名 %s 与已有站点「%s」的监听端口 %d 冲突", domain, name, c.Site.ListenPort))
			}
		}
		if currentUser(r).Role == "operator" {
			if err := validateOperatorRoutes(nil, c.Site); err != nil {
				c.Supported, c.Recommended = false, false
				c.Warnings = append(c.Warnings, err.Error())
			}
		}
	}
	return plan, nil
}

func (s *Server) previewNginxImport(r *http.Request) (any, error) {
	var input struct {
		Config         string `json:"config"`
		DefaultMode    string `json:"default_mode"`
		DefaultEnabled bool   `json:"default_enabled"`
		NodeID         string `json:"node_id"`
	}
	r.Body = http.MaxBytesReader(nil, r.Body, 1<<20)
	if err := decode(r, &input); err != nil {
		return nil, err
	}
	if strings.TrimSpace(input.Config) == "" {
		return nil, bad("config required")
	}
	if input.DefaultMode != "" && !model.ValidSiteMode(input.DefaultMode) {
		return nil, bad("invalid default_mode")
	}
	plan, err := nginximport.ParseConfig(input.Config, nginximport.ParseOptions{DefaultMode: input.DefaultMode, DefaultEnabled: input.DefaultEnabled, NodeID: input.NodeID})
	if err != nil {
		return nil, bad(err.Error())
	}
	return s.annotateNginxPlan(r, plan, input.NodeID)
}

// scanLocalNginx scans only fixed standard Nginx config locations on this host.
// Strictly admin-only (enforced by rbac.go), accepts NO user path input, and
// never reads TLS private key files from disk.
func (s *Server) scanLocalNginx(r *http.Request) (any, error) {
	var input struct {
		DefaultMode    string `json:"default_mode"`
		DefaultEnabled bool   `json:"default_enabled"`
		NodeID         string `json:"node_id"`
	}
	r.Body = http.MaxBytesReader(nil, r.Body, 64<<10)
	if r.ContentLength != 0 {
		if err := decode(r, &input); err != nil {
			return nil, err
		}
	}
	if input.DefaultMode != "" && !model.ValidSiteMode(input.DefaultMode) {
		return nil, bad("invalid default_mode")
	}
	var paths []string
	if localNginxPaths != nil {
		paths = localNginxPaths()
	}
	plan, err := nginximport.ParseLocalNginx(paths, nginximport.ParseOptions{
		IncludeCerts:   false,
		DefaultMode:    input.DefaultMode,
		DefaultEnabled: input.DefaultEnabled,
		NodeID:         input.NodeID,
	})
	if err != nil {
		return nil, bad(err.Error())
	}
	if len(plan.ScannedFiles) == 0 && len(plan.Candidates) == 0 {
		plan.Warnings = append(plan.Warnings, "未在本机标准目录（/etc/nginx、宝塔、1Panel）找到可读的 Nginx 配置文件，请手动上传 .conf 文件或运行 sudo mogate-ctl import-nginx --path <路径>")
	}
	return s.annotateNginxPlan(r, plan, input.NodeID)
}

func (s *Server) applyNginxImport(r *http.Request) (any, error) {
	var input struct {
		Sites []model.Site `json:"sites"`
	}
	r.Body = http.MaxBytesReader(nil, r.Body, 2<<20)
	if err := decode(r, &input); err != nil {
		return nil, err
	}
	if len(input.Sites) == 0 || len(input.Sites) > 100 {
		return nil, bad("每次需导入 1 至 100 个站点")
	}
	s.write.Lock()
	defer s.write.Unlock()
	policy, err := s.loadPolicy()
	if err != nil {
		return nil, err
	}
	settings, err := s.Store.Settings()
	if err != nil {
		return nil, err
	}
	ids := map[string]bool{}
	for _, site := range policy.Sites {
		ids[site.ID] = true
	}
	now := time.Now().UTC()
	var domains []string
	for i := range input.Sites {
		site := &input.Sites[i]
		if strings.TrimSpace(site.ID) == "" || ids[site.ID] {
			site.ID = model.NewID("site")
		}
		ids[site.ID] = true
		if currentUser(r).Role != "admin" {
			if err := validateOperatorRoutes(nil, *site); err != nil {
				return nil, err
			}
		}
		if !isLocalSite(*site) {
			if _, err := s.Store.FleetNode(site.NodeID); errors.Is(err, storage.ErrNotFound) {
				return nil, bad("unknown node_id")
			} else if err != nil {
				return nil, err
			}
		}
		if strings.TrimSpace(site.Name) == "" {
			return nil, bad("name required")
		}
		if site.AutoTLS && !settings.AutoTLSOpen {
			return nil, bad("管理员尚未开放自动证书申请，请先在系统设置中开启")
		}
		site.CreatedAt, site.UpdatedAt = now, now
		site.Requests24h, site.Blocked24h = 0, 0
		site.WaitingRoomStats = model.WaitingRoomStats{}
		site.KeyPEMSet = false
		site.AuthGate.PasswordHash = ""
		if site.WaitingRoom == (model.WaitingRoomConfig{}) {
			site.WaitingRoom = model.DefaultWaitingRoom()
		}
		if site.Mode == "" {
			site.Mode = "observe"
		}
		model.NormalizeSite(site)
		if err := validateFeatures(*site); err != nil {
			return nil, err
		}
		// ValidateSite includes gateway, pool, policy and TLS validation.
		if err := proxy.ValidateSite(*site); err != nil {
			return nil, bad(fmt.Sprintf("站点 %d: %v", i+1, err))
		}
		s.proxy.CertStatus(r.Context(), *site).Apply(site)
		domains = append(domains, site.Domains...)
	}
	policy.Sites = append(policy.Sites, input.Sites...)
	publish, err := s.pipeline.Prepare(policy)
	if err != nil {
		return nil, bad(err.Error())
	}
	// ReloadConfig reserves all listeners before invoking the commit callback.
	// Only new IDs can be written, so an interrupted batch can be undone safely.
	err = s.applySites(policy.Sites, settings, func() error {
		for i, site := range input.Sites {
			if err := s.Store.SaveSite(site); err != nil {
				for _, saved := range input.Sites[:i] {
					err = errors.Join(err, s.Store.DeleteSite(saved.ID))
				}
				return err
			}
		}
		publish()
		return nil
	})
	if err != nil {
		return nil, err
	}
	entry := storage.AuditLog{
		Action: "sites.import.nginx", Username: auditLabel(currentUser(r).Username),
		ClientIP: s.proxy.ClientIP(r), Status: "success", Target: "/sites/import/nginx/apply",
		Detail: auditLabel(fmt.Sprintf("count=%d domains=%s", len(input.Sites), strings.Join(domains, ","))),
	}
	if err := s.Store.RecordAudit(entry); err != nil {
		log.Printf("audit write failed for %s: %v", entry.Action, err)
	}
	// Site.KeyPEM has no omitempty tag. Omit the field entirely on this endpoint.
	type importedSite struct {
		model.Site
		KeyPEM string `json:"key_pem,omitempty"`
	}
	items := make([]importedSite, len(input.Sites))
	for i, site := range input.Sites {
		redactSite(&site)
		items[i].Site = site
	}
	return map[string]any{"imported": len(items), "items": items}, nil
}
