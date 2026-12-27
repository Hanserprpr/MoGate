package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"mogate/internal/model"
	"mogate/internal/proxy"
)

type siteBatchInput struct {
	IDs      []string             `json:"ids"`
	Enabled  *bool                `json:"enabled"`
	Mode     *string              `json:"mode"`
	Expected map[string]time.Time `json:"expected_updated_at"`
}

type siteBatchResult struct {
	Updated   int `json:"updated"`
	ids       []string
	operation string
}

// No domains or configuration objects are accepted. A multi-domain site is
// still a single target, and a stale selection must never expand to new IDs.
func (s *Server) changeSiteBatch(r *http.Request) (any, error) {
	var raw json.RawMessage
	if err := decode(r, &raw); err != nil {
		return nil, err
	}
	var in siteBatchInput
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || (in.Enabled == nil) == (in.Mode == nil) || in.Mode != nil && !model.ValidSiteMode(*in.Mode) {
		return nil, bad("请指定一项操作：启停站点或切换防护模式")
	}
	if len(in.IDs) < 1 || len(in.IDs) > 100 {
		return nil, bad("每次请选择 1 至 100 个网站")
	}
	if in.Expected != nil && len(in.Expected) != len(in.IDs) {
		return nil, bad("站点版本与所选范围不一致")
	}
	wanted := make(map[string]bool, len(in.IDs))
	for _, id := range in.IDs {
		if strings.TrimSpace(id) == "" || wanted[id] {
			return nil, bad("站点 ID 不能为空或重复")
		}
		wanted[id] = true
	}
	result := siteBatchResult{ids: in.IDs}
	if in.Enabled != nil {
		result.operation = fmt.Sprintf("enabled=%t", *in.Enabled)
	} else {
		result.operation = "mode=" + *in.Mode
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
	emergency, err := s.Store.EmergencyStatus()
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	var changed []string
	var nodes map[string]bool
	for i, old := range policy.Sites {
		if !wanted[old.ID] {
			continue
		}
		delete(wanted, old.ID)
		if old.Stream != nil {
			return nil, bad("批量操作仅支持网站，不支持四层转发")
		}
		if in.Expected != nil {
			if stamp, ok := in.Expected[old.ID]; !ok || !stamp.Equal(old.UpdatedAt) {
				return nil, &clientError{http.StatusConflict, "站点配置已变化，请刷新列表后重新确认"}
			}
		}
		if in.Enabled != nil && old.Enabled == *in.Enabled || in.Mode != nil && old.Mode == *in.Mode {
			continue
		}
		if slices.Contains(emergency.SiteIDs, old.ID) {
			return nil, &clientError{http.StatusConflict, "所选站点处于紧急防护中，请先恢复常态"}
		}
		if !isLocalSite(old) {
			if nodes == nil {
				fleet, err := s.Store.FleetNodes()
				if err != nil {
					return nil, err
				}
				nodes = make(map[string]bool, len(fleet))
				for _, n := range fleet {
					nodes[n.ID] = true
				}
			}
			if !nodes[old.NodeID] {
				return nil, bad("目标节点不存在，请刷新列表")
			}
		}
		next := old
		if in.Enabled != nil {
			next.Enabled = *in.Enabled
			if currentUser(r).Role != "admin" {
				if err := validateOperatorRoutes(&old, next); err != nil {
					return nil, err
				}
			}
			if next.Enabled && len(next.ImportReview) > 0 {
				return nil, bad("请先编辑站点并确认已核对导入配置")
			}
			if next.Enabled && next.AutoTLS && !settings.AutoTLSOpen {
				return nil, bad("管理员尚未开放自动证书申请，请先在系统设置中开启")
			}
		} else {
			next.Mode = *in.Mode
		}
		next.UpdatedAt = now
		if strings.TrimSpace(next.Name) == "" {
			return nil, bad("站点名称不能为空")
		}
		if err := validateFeatures(next); err != nil {
			return nil, err
		}
		if err := proxy.ValidateSite(next); err != nil {
			return nil, bad(err.Error())
		}
		policy.Sites[i] = next
		changed = append(changed, next.ID)
	}
	if len(wanted) > 0 {
		return nil, &clientError{http.StatusNotFound, "所选站点已不存在，请刷新列表"}
	}
	if len(changed) == 0 {
		return result, nil
	}
	publish, err := s.pipeline.Prepare(policy)
	if err != nil {
		return nil, bad(err.Error())
	}
	if err := s.applySites(policy.Sites, settings, func() error {
		if err := s.Store.ChangeSiteBatch(changed, in.Enabled, in.Mode, now); err != nil {
			return err
		}
		publish()
		return nil
	}); err != nil {
		return nil, err
	}
	result.Updated = len(changed)
	return result, nil
}
