package api

import (
	"errors"
	"net/http"
	"slices"
	"sync"
	"time"

	"mogate/internal/model"
	"mogate/internal/storage"
)

// A demand is scoped to an assignment, configuration and exact log filter.
// Runtime subscriptions renew while the drawer is open; logs are one-shot.
type runtimeKey struct {
	model.LogWindow
	node, site, collection string
	offset                 int
	stamp                  int64
	logs                   bool
	keyword                string
	status, limit          int
}

type runtimeEntry struct {
	started, expires, sent, sampled time.Time
	requestID                       string
	result                          *runtimeReport
	cleanup                         *time.Timer
}

type runtimeRegistry struct {
	mu          sync.Mutex
	capable     map[string]bool
	collections map[string]bool
	entries     map[runtimeKey]*runtimeEntry
}

type remoteStatus struct {
	NodeID          string     `json:"node_id"`
	NodeName        string     `json:"node_name"`
	Status          string     `json:"status"`
	LastSeenAt      *time.Time `json:"last_seen_at"`
	AppliedRevision int64      `json:"applied_revision"`
	DesiredRevision int64      `json:"desired_revision"`
	SyncRequested   bool       `json:"sync_requested"`
	LastError       string     `json:"last_error,omitempty"`
	State           string     `json:"state"`
	SampledAt       *time.Time `json:"sampled_at,omitempty"`
	Message         string     `json:"message,omitempty"`
}

func (reg *runtimeRegistry) forget(id string) {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	delete(reg.capable, id)
	delete(reg.collections, id)
	for k := range reg.entries {
		if k.node == id {
			delete(reg.entries, k)
		}
	}
}

func (reg *runtimeRegistry) prune(now time.Time) {
	for k, e := range reg.entries {
		if !e.expires.After(now) {
			delete(reg.entries, k)
		}
	}
}

// A node can only pull active requests for its own sites. The fresh lookup
// prevents forwarding a log filter after a site moved to a different node.
func (s *Server) runtimeQueries(node string, capable, collections bool, now time.Time) []model.FleetRuntimeQuery {
	reg := &s.runtimeReports
	reg.mu.Lock()
	defer reg.mu.Unlock()
	reg.prune(now)
	if reg.capable == nil {
		reg.capable = make(map[string]bool)
		reg.collections = make(map[string]bool)
	}
	reg.capable[node] = capable
	reg.collections[node] = collections
	var queries []model.FleetRuntimeQuery
	var pending []runtimeKey
	for k, e := range reg.entries {
		if k.node != node {
			continue
		}
		if !capable || k.collection != "" && !collections {
			delete(reg.entries, k)
			continue
		}
		if k.logs && e.result != nil || e.requestID != "" && now.Sub(e.sent) < 15*time.Second {
			continue
		}
		// Stop refreshing completed collections when the console closes.
		if k.collection != "" && e.result != nil && (now.Sub(e.sampled) < 5*time.Second || e.expires.Sub(now) < 25*time.Second) {
			continue
		}
		pending = append(pending, k)
	}
	// One worker accepts eight queries per heartbeat. Rotate subscriptions
	// by last dispatch so that new requests take priority over refreshes.
	slices.SortFunc(pending, func(a, b runtimeKey) int { return reg.entries[a].sent.Compare(reg.entries[b].sent) })
	for _, k := range pending {
		if len(queries) == 8 {
			break
		}
		e := reg.entries[k]
		if k.collection != model.RuntimeDecisions {
			site, err := s.Store.Site(k.site)
			if err != nil || !assignedTo(site, node) || site.UpdatedAt.UnixNano() != k.stamp {
				delete(reg.entries, k)
				continue
			}
		}
		e.sent = now
		e.requestID = model.NewID("runtime")
		queries = append(queries, model.FleetRuntimeQuery{ID: e.requestID, SiteID: k.site, Collection: k.collection, Offset: k.offset, Logs: k.logs, Keyword: k.keyword, Status: k.status, Limit: k.limit, LogWindow: k.LogWindow})
	}
	return queries
}

func (s *Server) remoteRuntime(site model.Site, q model.FleetRuntimeQuery, refresh bool) (any, error) {
	n, err := s.Store.FleetNode(site.NodeID)
	meta := &remoteStatus{NodeID: site.NodeID, NodeName: n.Name, Status: n.Status, LastSeenAt: n.LastSeenAt,
		AppliedRevision: n.AppliedRevision, DesiredRevision: n.DesiredRevision, SyncRequested: n.SyncRequested, LastError: n.LastError}
	view := runtimeView{Remote: meta}
	if errors.Is(err, storage.ErrNotFound) {
		meta.State, meta.Status, meta.Message = "missing", "missing", "目标节点已移除，请检查站点部署范围。"
		return view, nil
	}
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	reg := &s.runtimeReports
	reg.mu.Lock()
	defer reg.mu.Unlock()
	reg.prune(now)
	k := runtimeKey{node: n.ID, site: site.ID, collection: q.Collection, offset: q.Offset, stamp: site.UpdatedAt.UnixNano(), logs: q.Logs, keyword: q.Keyword, status: q.Status, limit: q.Limit, LogWindow: q.LogWindow}
	e := reg.entries[k]
	if n.LastSeenAt == nil || now.Sub(*n.LastSeenAt) > 45*time.Second {
		meta.Status, meta.State, meta.Message = "offline", "offline", "节点离线，请检查节点服务与主控连接。"
		return view, nil
	}
	if capable, known := reg.capable[n.ID]; known && !capable {
		meta.State, meta.Message = "unsupported", "节点暂不支持远程运行监控，请将节点升级至 v1.5.2 或更高版本。"
		return view, nil
	}
	if q.Collection != "" {
		if supported, known := reg.collections[n.ID]; known && !supported {
			meta.State, meta.Message = "unsupported", "节点版本不支持此项查询，请升级节点。"
			return view, nil
		}
		if n.AppliedRevision != n.DesiredRevision || n.AppliedRevision == 0 || n.SyncRequested {
			meta.State, meta.Message = "stale", "节点策略尚未同步。"
			return view, nil
		}
	}
	wake := e == nil || refresh && q.Logs
	if e == nil {
		count := 0
		for key := range reg.entries {
			if key.node == n.ID && (key.collection == "") == (k.collection == "") {
				count++
			}
		}
		limit := 8
		if k.collection != "" {
			limit = 24
		}
		if count >= limit || len(reg.entries) >= 128 {
			return nil, &clientError{http.StatusTooManyRequests, "运行查询较多，请稍后重试"}
		}
		if reg.entries == nil {
			reg.entries = make(map[runtimeKey]*runtimeEntry)
		}
		e = &runtimeEntry{started: now}
		reg.entries[k] = e
	} else if refresh && q.Logs && e.result != nil {
		*e = runtimeEntry{started: now}
	}
	if !q.Logs || e.expires.IsZero() {
		e.expires = now.Add(35 * time.Second)
		if k.logs || k.collection != "" {
			// A renewal extends the expiry even if all subsequent heartbeats stop.
			if e.cleanup == nil {
				e.cleanup = time.AfterFunc(36*time.Second, func() {
					reg.mu.Lock()
					defer reg.mu.Unlock()
					reg.prune(time.Now())
				})
			} else {
				e.cleanup.Reset(36 * time.Second)
			}
		}
	}
	res := e.result
	if wake || !q.Logs && now.Sub(e.sampled) >= 5*time.Second && now.Sub(e.sent) >= 5*time.Second {
		s.fleetStreams.wake(n.ID)
	}
	if res == nil {
		if now.Sub(e.started) > 30*time.Second {
			meta.State, meta.Message = "error", "未收到运行报告，请检查节点版本及主控反向代理是否允许 POST /api/v1/fleet/runtime。"
		} else {
			meta.State, meta.Message = "pending", "正在等待节点回传，使用 HTTPS 心跳时通常需要约 10 秒。"
		}
		return view, nil
	}
	if res.Failure != "" {
		meta.State, meta.Message = "error", "节点未加载该站点，请核对同步版本与节点错误。"
		if res.Failure == "logs" {
			meta.Message = "节点无法读取访问日志，请检查日志配置及读取权限。"
		}
		return view, nil
	}
	sampled := e.sampled
	meta.SampledAt = &sampled
	meta.State = "ready"
	if !q.Logs && (now.Sub(sampled) > 25*time.Second || res.Revision != n.DesiredRevision) {
		meta.State, meta.Message = "stale", "报告已过期或策略版本与主控不一致。"
	}
	if q.Collection != "" {
		if meta.State == "ready" {
			view.collection = res.Collection
		}
		return view, nil
	}
	if q.Logs {
		if q.LogWindow != (model.LogWindow{}) && !res.Logs.Windowed {
			meta.State = "unsupported"
			meta.Message = "节点不支持访问日志分页和高级筛选，请先升级节点。"
			return view, nil
		}
		// A completed detail does not occupy a query slot while browsing other rows.
		if k.DetailID != "" {
			delete(reg.entries, k)
		}
		return remoteLogView{Remote: meta, AccessPage: res.Logs}, nil
	}
	view.runtimeMetrics = res.Metrics
	return view, nil
}
