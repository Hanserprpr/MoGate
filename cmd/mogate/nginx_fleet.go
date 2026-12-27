package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"mogate/internal/config"
	"mogate/internal/fleet"
	"mogate/internal/model"
	"mogate/internal/nginximport"
)

// mogate-ctl runs preview and confirmation in separate processes. Never
// switch destinations (including back to standalone) between those passes.
func nginxImportAgent(cfg config.Config) (*model.FleetAgentConfig, error) {
	agent, err := fleet.LoadAgentConfig(cfg.DataDir)
	if err != nil {
		return nil, errors.New("无法读取节点接入信息，已中止导入。请检查 mogate-ctl fleet status。")
	}
	target := "local"
	if agent != nil {
		if strings.ContainsAny(agent.NodeID+agent.HubURL, " \t\r\n") {
			return nil, errors.New("节点或主控地址无效，已中止导入。")
		}
		target = agent.NodeID + " " + agent.HubURL
	}
	if expected := os.Getenv("MOGATE_IMPORT_EXPECT_NODE"); expected != "" && expected != target {
		return nil, errors.New("预览后节点或主控已变更，已中止导入。请重新预览。")
	}
	if agent != nil {
		if cfg.Command.NginxEnable {
			return nil, errors.New("受管节点不支持 --enable。请先将站点以禁用状态提交到主控，核对后再启用。")
		}
		if node := cfg.Command.NginxNode; node != "" && node != agent.NodeID {
			return nil, errors.New("受管节点只能为本节点导入站点。")
		}
	}
	return agent, nil
}

func (s *nginxSelection) checkHub(agent model.FleetAgentConfig, plan *nginximport.ImportPlan) error {
	if len(s.ready) > model.FleetImportMaxSites {
		return fmt.Errorf("每次最多向主控提交 %d 个站点，请用 --path 分批导入。", model.FleetImportMaxSites)
	}
	response, err := fleet.ImportNginx(context.Background(), agent, s.ready, true)
	if err != nil {
		return fmt.Errorf("主控预览失败，本机未写入站点：%w", err)
	}
	if len(response.Conflicts) == 0 {
		return nil
	}
	// Filter in the original order so the displayed batch matches submission.
	for _, i := range response.Conflicts {
		idx := s.indexes[i]
		s.status[idx] = "跳过-冲突"
		c := &plan.Candidates[idx]
		c.Conflicts = append(c.Conflicts, "监听范围或域名与主控中分配到本节点的站点冲突")
	}
	kept := s.ready[:0]
	for i, idx := range s.indexes {
		if s.status[idx] != "跳过-冲突" {
			kept = append(kept, s.ready[i])
		}
	}
	s.ready = kept
	return nil
}
