package api

import (
	"context"
	"net/http"
	"sync"
	"time"

	"mogate/internal/model"
)

const roomClearTimeout = 25 * time.Second

var (
	roomClearUnknown = &clientError{http.StatusGatewayTimeout, "未及时收到全部节点的清空回执，结果未知，请先刷新并核对各节点人数。"}
	roomClearChanged = &clientError{http.StatusConflict, "节点或站点配置已变化，无法确认全部清空，请刷新并核对各节点人数。"}
)

type roomClearRegistry struct {
	mu      sync.Mutex
	pending map[string]*pendingRoomClear    // Hub: one in-flight operation per site.
	applied map[string]model.FleetRoomClear // Agent: guarded by Server.write.
}

type pendingRoomClear struct {
	stamp, revision int64
	expires         time.Time
	scope           string
	targets         map[string]*clearTarget
	remaining       int
	done            chan error
}

type clearTarget struct {
	id        string
	confirmed bool
}

func (p *pendingRoomClear) finish(err error) {
	p.remaining = 0
	p.done <- err
}

func (reg *roomClearRegistry) forget(node string) {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	for _, p := range reg.pending {
		if p.remaining > 0 && p.targets[node] != nil {
			p.finish(roomClearChanged)
		}
	}
}

// Validate the whole deployment before dispatch. Never wait under Server.write:
// policy edits, heartbeats and node removal must be able to make progress.
func (s *Server) startRoomClear(id string) (*pendingRoomClear, error) {
	s.write.Lock()
	defer s.write.Unlock()
	site, err := s.Store.Site(id)
	if err != nil {
		return nil, err
	}
	if site.NodeID != "*" && isLocalSite(site) {
		s.proxy.ClearWaitingRoom(id)
		return nil, nil
	}
	// Serialize the readiness check with heartbeat publication and node removal.
	s.fleetBans.mu.Lock()
	defer s.fleetBans.mu.Unlock()
	targets := make(map[string]*clearTarget)
	if site.NodeID == "*" {
		nodes, err := s.Store.FleetNodes()
		if err != nil {
			return nil, err
		}
		for _, node := range nodes {
			targets[node.ID] = &clearTarget{}
		}
		if len(targets) == 0 {
			s.proxy.ClearWaitingRoom(id)
			return nil, nil
		}
	} else {
		targets[site.NodeID] = &clearTarget{}
	}
	if state := s.waitingRoomStats(site).State; state != "ready" || !site.Enabled || !site.WaitingRoom.Enabled || site.Mode == "bypass" {
		return nil, &clientError{http.StatusConflict, "等候室未启用或节点数据不完整，请检查节点状态和版本后再清空。"}
	}
	rev, err := s.Store.PolicyRevision()
	if err != nil {
		return nil, err
	}
	reg := &s.roomClears
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if reg.pending == nil {
		reg.pending = make(map[string]*pendingRoomClear)
	}
	if reg.pending[id] != nil {
		return nil, &clientError{http.StatusConflict, "该站点正在清空等候室，请等待操作完成。"}
	}
	if len(reg.pending) >= 8 {
		return nil, &clientError{http.StatusTooManyRequests, "正在清空的站点较多，请稍后重试。"}
	}
	p := &pendingRoomClear{
		scope: site.NodeID, stamp: site.UpdatedAt.UnixNano(), revision: rev,
		expires: time.Now().UTC().Add(roomClearTimeout), targets: targets,
		remaining: len(targets), done: make(chan error, 1),
	}
	reg.pending[id] = p
	for node := range targets {
		s.fleetStreams.wake(node)
	}
	return p, nil
}

func (s *Server) clearWaitingRoom(ctx context.Context, id string) error {
	p, err := s.startRoomClear(id)
	if p == nil {
		return err
	}
	defer func() {
		s.roomClears.mu.Lock()
		delete(s.roomClears.pending, id)
		s.roomClears.mu.Unlock()
	}()
	select {
	case <-ctx.Done():
		return roomClearUnknown
	case <-time.After(time.Until(p.expires)):
		return roomClearUnknown
	case err = <-p.done:
		if err != nil {
			return err
		}
	}
	// Only clear a broadcast site's local sessions after every assigned node
	// acknowledged success and the original deployment is still current.
	s.write.Lock()
	defer s.write.Unlock()
	if !p.current(s, id) {
		return roomClearChanged
	}
	if p.scope == "*" {
		s.proxy.ClearWaitingRoom(id)
	}
	return nil
}

// Fleet membership changes do not necessarily bump the policy revision.
// Check both before dispatching and before completing a broadcast operation.
func (p *pendingRoomClear) current(s *Server, id string) bool {
	site, err := s.Store.Site(id)
	if err != nil || site.UpdatedAt.UnixNano() != p.stamp || site.NodeID != p.scope {
		return false
	}
	if p.scope != "*" {
		n, err := s.Store.FleetNode(p.scope)
		return err == nil && n.DesiredRevision == p.revision
	}
	nodes, err := s.Store.FleetNodes()
	if err != nil || len(nodes) != len(p.targets) {
		return false
	}
	for _, node := range nodes {
		if p.targets[node.ID] == nil || node.DesiredRevision != p.revision {
			return false
		}
	}
	return true
}

// Each command is sent just once. A lost response must never trigger a second
// clear that would revoke sessions admitted after the first one.
func (s *Server) roomClearHeartbeat(node string, hb model.FleetHeartbeatRequest, now time.Time) []model.FleetRoomClear {
	reg := &s.roomClears
	reg.mu.Lock()
	defer reg.mu.Unlock()
	var out []model.FleetRoomClear
	for id, p := range reg.pending {
		target := p.targets[node]
		if p.remaining == 0 || target == nil || target.confirmed {
			continue
		}
		if !now.Before(p.expires) {
			p.finish(roomClearUnknown)
			continue
		}
		// A pending resync suppresses this heartbeat's room sample.
		s.roomReports.mu.RLock()
		report := s.roomReports.nodes[node]
		_, sampled := report.sites[id]
		s.roomReports.mu.RUnlock()
		if !sampled || !report.at.Equal(now) || hb.AppliedRevision != p.revision || !p.current(s, id) {
			p.finish(roomClearChanged)
			continue
		}
		if target.id == "" {
			cmd := model.FleetRoomClear{ID: model.NewID("clear"), SiteID: id, NodeID: node, Revision: p.revision, SiteStamp: p.stamp, ExpiresAt: p.expires}
			target.id = cmd.ID
			out = append(out, cmd)
			continue
		}
		for _, ack := range hb.RoomAcks {
			if ack.ID != target.id || ack.SiteID != id || ack.Revision != p.revision {
				continue
			}
			target.confirmed = ack.Success
			p.remaining--
			if !ack.Success {
				p.finish(&clientError{http.StatusConflict, "节点拒绝清空等候室，部分节点可能已执行，请先核对各节点人数。"})
			} else if p.remaining == 0 {
				p.finish(nil)
			}
			break
		}
	}
	return out
}

// ApplyRoomClears runs on the managed node only. Serialize with snapshot
// application and remember completed commands through their expiry.
func (s *Server) ApplyRoomClears(commands []model.FleetRoomClear) []model.FleetRoomAck {
	s.write.Lock()
	defer s.write.Unlock()
	cfg := s.fleetManaged.Load()
	if cfg == nil {
		return nil
	}
	reg := &s.roomClears
	if reg.applied == nil {
		reg.applied = make(map[string]model.FleetRoomClear)
	}
	now := time.Now()
	for id, cmd := range reg.applied {
		if !cmd.ExpiresAt.After(now) {
			delete(reg.applied, id)
		}
	}
	var acks []model.FleetRoomAck
	for _, cmd := range commands[:min(len(commands), 8)] {
		if cmd.ID == "" || len(cmd.ID) > 512 || cmd.SiteID == "" || len(cmd.SiteID) > 512 || cmd.NodeID != cfg.NodeID {
			continue
		}
		ack := model.FleetRoomAck{ID: cmd.ID, SiteID: cmd.SiteID, Revision: cmd.Revision}
		if prev, ok := reg.applied[cmd.ID]; ok {
			ack.Success = prev == cmd
		} else if cmd.Revision > 0 && cmd.Revision == s.fleetApplied.Load() && cmd.ExpiresAt.After(now) && cmd.ExpiresAt.Sub(now) <= time.Minute && len(reg.applied) < 512 {
			site, err := s.Store.Site(cmd.SiteID)
			if err == nil && isLocalSite(site) && site.UpdatedAt.UnixNano() == cmd.SiteStamp && site.Enabled && site.Mode != "bypass" && site.WaitingRoom.Enabled {
				s.proxy.ClearWaitingRoom(site.ID)
				reg.applied[cmd.ID] = cmd
				ack.Success = true
			}
		}
		acks = append(acks, ack)
	}
	return acks
}
