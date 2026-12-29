package api

import (
	"math"
	"net/http"
	"sync"
	"time"

	"mogate/internal/model"
)

const roomReportLimit = 1024

// Live samples update only the room cache. They must never acknowledge a
// policy change, extend node liveness or complete a destructive command.
func (s *Server) receiveLiveRooms(r *http.Request, node string, frame model.FleetStreamFrame) {
	if frame.Revision <= 0 || frame.Rooms == nil || len(frame.Rooms.Sites) > roomReportLimit {
		return
	}
	s.fleetBans.mu.Lock()
	defer s.fleetBans.mu.Unlock()
	if !s.validFleetStream(r, node) {
		return
	}
	reg := &s.roomReports
	reg.mu.RLock()
	prev := reg.nodes[node]
	reg.mu.RUnlock()
	if !prev.supported || prev.revision != frame.Revision {
		return
	}
	s.recordRoomReport(node, model.FleetHeartbeatRequest{AppliedRevision: frame.Revision, Rooms: frame.Rooms}, time.Now().UTC())
}

func (s *Server) liveRoomStats(_ *http.Request) (any, error) {
	sites, err := s.Store.WaitingRoomSites()
	if err != nil {
		return nil, err
	}
	view := roomView{server: s}
	stats := make([]model.WaitingRoomStats, 0, len(sites))
	watch := make(map[string]bool)
	for _, site := range sites {
		stats = append(stats, view.stats(site, ""))
		if site.NodeID == "*" {
			for id := range view.sources {
				watch[id] = true
			}
		} else if !isLocalSite(site) {
			watch[site.NodeID] = true
		}
	}
	for id := range watch {
		s.fleetStreams.watch(id)
	}
	return items(stats, nil)
}

// Before the first verified snapshot, the node might still be serving a
// pre-join local configuration. Announce support but never send that data.
func (s *Server) FleetRoomReport() *model.FleetRoomReport {
	report := &model.FleetRoomReport{}
	if s.fleetManaged.Load() != nil && s.fleetApplied.Load() > 0 {
		report.Sites = s.proxy.WaitingRoomSamples(roomReportLimit)
	}
	return report
}

type roomReportRegistry struct {
	mu    sync.RWMutex
	nodes map[string]roomReport
}

type roomReport struct {
	at        time.Time
	revision  int64
	supported bool
	sites     map[string]model.WaitingRoomStats
}

func (reg *roomReportRegistry) forget(id string) {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	delete(reg.nodes, id)
}

// Replace the complete per-node sample on every heartbeat. The node identity
// comes from authentication; site ownership is checked against the current
// assignment when reading. Never trust node-supplied status or timestamps.
func (s *Server) recordRoomReport(nodeID string, hb model.FleetHeartbeatRequest, now time.Time) {
	report := roomReport{at: now, revision: hb.AppliedRevision, supported: hb.Rooms != nil}
	if hb.Rooms != nil && len(hb.Rooms.Sites) <= roomReportLimit {
		report.sites = make(map[string]model.WaitingRoomStats, len(hb.Rooms.Sites))
		for _, v := range hb.Rooms.Sites {
			if v.SiteID == "" || len(v.SiteID) > 512 || v.ActiveUsers < 0 || v.ActiveUsers > math.MaxInt32 ||
				v.OnlineUsers != nil && (*v.OnlineUsers < 0 || *v.OnlineUsers > v.ActiveUsers) ||
				v.QueuedUsers < 0 || v.QueuedUsers > 65536 || v.AvgWaitSec < 0 || v.AvgWaitSec > math.MaxInt32 ||
				math.IsNaN(v.AvgWaitSec) || v.Promoted > 1<<53 || v.Promoted == 0 && v.AvgWaitSec != 0 {
				continue
			}
			if _, duplicate := report.sites[v.SiteID]; duplicate {
				report.sites = nil
				break
			}
			var online *int
			if v.OnlineUsers != nil {
				n := *v.OnlineUsers
				online = &n
			}
			report.sites[v.SiteID] = model.WaitingRoomStats{ActiveUsers: v.ActiveUsers, OnlineUsers: online, QueuedUsers: v.QueuedUsers,
				Promoted: v.Promoted, AvgWaitSec: v.AvgWaitSec}
		}
	}
	reg := &s.roomReports
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if reg.nodes == nil {
		reg.nodes = make(map[string]roomReport)
	}
	reg.nodes[nodeID] = report
}

// Build a single, request-local view lazily for the entire site list. The
// registry only replaces reports, so snapshots remain immutable after unlock.
type roomView struct {
	server  *Server
	sources map[string]roomSource
}

type roomSource struct {
	roomReport
	state string
}

func (v *roomView) load() {
	v.sources = make(map[string]roomSource)
	nodes, err := v.server.Store.FleetNodes()
	if err != nil {
		// Do not turn a failed roster read into a local-only total.
		v.sources = nil
		return
	}
	now := time.Now()
	reg := &v.server.roomReports
	reg.mu.RLock()
	defer reg.mu.RUnlock()
	for _, n := range nodes {
		sample, ok := reg.nodes[n.ID]
		source := roomSource{roomReport: sample}
		switch {
		case n.LastSeenAt == nil || now.Sub(*n.LastSeenAt) > 45*time.Second:
			source.state = "offline"
		case !ok:
			source.state = "pending"
		case !sample.supported:
			source.state = "unsupported"
		case sample.revision != n.DesiredRevision || sample.revision != n.AppliedRevision || now.Sub(sample.at) > 25*time.Second:
			source.state = "stale"
		}
		v.sources[n.ID] = source
	}
}

func (s *Server) waitingRoomStats(site model.Site) model.WaitingRoomStats {
	view := roomView{server: s}
	return view.stats(site, "")
}

func (v *roomView) stats(site model.Site, target string) model.WaitingRoomStats {
	cfg := site.WaitingRoom
	out := model.WaitingRoomStats{SiteID: site.ID, Enabled: cfg.Enabled, MaxConcurrent: cfg.MaxConcurrent, State: "ready"}
	if !site.Enabled || !cfg.Enabled {
		out.State = "disabled"
		return out
	}
	if site.Mode == "bypass" {
		out.State = "bypass"
		return out
	}
	scope := site.NodeID
	if scope == "*" && target != "" {
		scope = target
	}
	if scope == "" || scope == "local" || scope == "*" {
		out = v.server.proxy.WaitingRoomStats(site)
		out.State = "ready"
		if scope != "*" {
			return out
		}
	}
	if v.sources == nil {
		v.load()
		if v.sources == nil {
			out.State = "pending"
			return out
		}
	}
	if scope != "*" {
		src, ok := v.sources[scope]
		if !ok {
			out.State = "missing"
			return out
		}
		out.State = src.add(&out, cfg.MaxConcurrent)
		return out
	}

	// Broadcast sites have one independent room on the hub and each agent.
	// Include only measured capacity and weight means by actual admissions.
	out.ReportingNodes, out.TotalNodes = 1, 1+len(v.sources)
	for _, src := range v.sources {
		if out.MaxConcurrent > math.MaxInt-cfg.MaxConcurrent || src.add(&out, cfg.MaxConcurrent) != "ready" {
			out.State = "partial"
			continue
		}
		out.ReportingNodes++
		out.MaxConcurrent += cfg.MaxConcurrent
	}
	return out
}

func (src roomSource) add(out *model.WaitingRoomStats, capacity int) string {
	if src.state != "" {
		return src.state
	}
	sample, ok := src.sites[out.SiteID]
	if !ok || sample.ActiveUsers > capacity || math.MaxUint64-out.Promoted < sample.Promoted {
		return "pending"
	}
	if out.SampledAt == nil || src.at.Before(*out.SampledAt) {
		out.SampledAt = &src.at
	}
	// Never count a legacy node as zero, even if it reports last.
	if sample.OnlineUsers == nil {
		out.OnlineUsers = nil
	} else if out.ReportingNodes == 0 || out.OnlineUsers != nil {
		n := *sample.OnlineUsers
		if out.OnlineUsers != nil {
			n += *out.OnlineUsers
		}
		out.OnlineUsers = &n
	}
	out.ActiveUsers += sample.ActiveUsers
	out.QueuedUsers += sample.QueuedUsers
	out.Promoted += sample.Promoted
	if sample.Promoted > 0 {
		out.AvgWaitSec += (sample.AvgWaitSec - out.AvgWaitSec) * (float64(sample.Promoted) / float64(out.Promoted))
	}
	return "ready"
}
