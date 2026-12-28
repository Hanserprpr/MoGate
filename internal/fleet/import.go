package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"mogate/internal/model"
)

// Build a separate allowlist for previews. Adding a new field to Site must
// never disclose it (especially keys, origins or headers) before confirmation.
type importBinding struct {
	NodeID          string              `json:"node_id"`
	Domains         []string            `json:"domains"`
	ListenPort      int                 `json:"listen_port"`
	ListenAddresses []string            `json:"listen_addresses,omitempty"`
	TLSEnabled      bool                `json:"tls_enabled"`
	HTTP3Enabled    bool                `json:"http3_enabled"`
	ForceHTTPS      bool                `json:"force_https"`
	Web             *model.WebConfig    `json:"web,omitempty"`
	Stream          *model.StreamConfig `json:"stream,omitempty"`
}

func previewBindings(sites []model.Site) []importBinding {
	bindings := make([]importBinding, len(sites))
	for i, s := range sites {
		b := importBinding{NodeID: s.NodeID, Domains: s.Domains, ListenPort: s.ListenPort, ListenAddresses: s.ListenAddresses,
			TLSEnabled: s.TLSEnabled, HTTP3Enabled: s.HTTP3Enabled, ForceHTTPS: s.ForceHTTPS}
		if s.Web != nil && s.Web.RedirectPort != 0 {
			b.Web = &model.WebConfig{RedirectPort: s.Web.RedirectPort}
		}
		if s.HasPanelHTTP() {
			b.Web = &model.WebConfig{PanelHTTP: s.Web.PanelHTTP.Clone()}
		}
		if s.Stream != nil {
			b.Stream = &model.StreamConfig{Protocol: s.Stream.Protocol}
		}
		bindings[i] = b
	}
	return bindings
}

// ImportNginx never uses the HTTP loopback exception allowed for heartbeats.
// An interrupted commit can have succeeded: always preview before retrying.
func ImportNginx(ctx context.Context, cfg model.FleetAgentConfig, sites []model.Site, dryRun bool) (model.FleetImportResponse, error) {
	var zero model.FleetImportResponse
	u, err := url.Parse(cfg.HubURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return zero, errors.New("向主控提交站点必须使用 HTTPS")
	}
	if cfg.NodeToken == "" || cfg.NodeID == "" || cfg.NodeID == "*" || cfg.NodeID == "local" {
		return zero, errors.New("受管节点凭据不完整")
	}
	if len(sites) > model.FleetImportMaxSites || !dryRun && len(sites) == 0 {
		return zero, fmt.Errorf("单次最多提交 %d 个站点，请用 --path 分批导入", model.FleetImportMaxSites)
	}
	for _, site := range sites {
		if site.Enabled || site.NodeID != cfg.NodeID {
			return zero, errors.New("只允许提交本节点的禁用站点")
		}
	}
	var data any = sites
	if dryRun {
		data = previewBindings(sites)
	}
	raw, err := json.Marshal(struct {
		Sites  any  `json:"sites"`
		DryRun bool `json:"dry_run"`
	}{data, dryRun})
	if err != nil || len(raw) > model.FleetImportMaxBytes {
		return zero, errors.New("无法编码站点或请求超过 8 MiB，请用 --path 分批导入")
	}
	client, err := NewHTTPClient(cfg.HubURL, cfg.HubCertPin)
	if err != nil {
		return zero, err
	}
	defer client.CloseIdleConnections()
	// Sentinels prevent a truncated success envelope from being accepted.
	result := model.FleetImportResponse{DryRun: !dryRun, Imported: -1}
	if err = send(ctx, client, cfg, "import-nginx", raw, &result); err != nil {
		return zero, importError(err)
	}
	invalid := errors.New("主控导入回执不匹配，请在主控核对站点后再试")
	if result.NodeID != cfg.NodeID || result.DryRun != dryRun || result.PolicyRevision < 1 || result.Conflicts == nil {
		return zero, invalid
	}
	if !dryRun {
		if result.Imported != len(sites) || len(result.Conflicts) != 0 {
			return zero, invalid
		}
	} else {
		if result.Imported != 0 {
			return zero, invalid
		}
		seen := make([]bool, len(sites))
		for _, i := range result.Conflicts {
			if i < 0 || i >= len(sites) || seen[i] {
				return zero, invalid
			}
			seen[i] = true
		}
	}
	return result, nil
}

func importError(err error) error {
	var status *hubStatusError
	if !errors.As(err, &status) {
		return errors.New("未收到有效的主控回执，请检查网络、HTTPS 证书及主控版本（需 v1.5.0 或更高），重试前先在主控核对站点")
	}
	msg := "主控未确认导入，请核对主控版本、反向代理及站点状态"
	switch status.status {
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		msg = "请先将主控升级到 v1.5.0 或更高版本，并检查 /api/v1/fleet/ 反向代理"
	case http.StatusUnauthorized, http.StatusForbidden:
		msg = "主控拒绝访问，请检查节点接入状态及主控版本（需 v1.5.0 或更高）"
	case http.StatusConflict:
		msg = "站点冲突或主控处于紧急防护状态，请在主控核对后重新预览"
	case http.StatusBadRequest:
		msg = "主控未通过配置校验，请核对证书、路由及节点归属"
	case http.StatusRequestEntityTooLarge:
		msg = "导入超过容量限制，请检查主控与反向代理限制或用 --path 分批提交"
	}
	return fmt.Errorf("%s（HTTP %d）", msg, status.status)
}
