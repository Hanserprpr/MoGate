package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"mogate/internal/model"
	"mogate/internal/proxy"
)

type runtimeMetrics struct {
	proxy.RuntimeStatus
	Cache  proxy.CacheStats  `json:"cache"`
	Stream proxy.StreamStats `json:"stream"`
}

type runtimeView struct {
	Local  bool          `json:"local"`
	Remote *remoteStatus `json:"remote,omitempty"`
	*runtimeMetrics
}

type remoteLogView struct {
	Remote *remoteStatus `json:"remote"`
	*proxy.AccessPage
}

func (s *Server) metricsForSite(site model.Site, clear bool) *runtimeMetrics {
	return &runtimeMetrics{RuntimeStatus: s.proxy.RuntimeStatus(site), Cache: s.proxy.SiteCache(site.ID, clear), Stream: s.proxy.StreamStatus(site.ID)}
}

// Keep the report protocol separate from the console. No policy objects,
// filesystem paths, node credentials or client-supplied URLs cross this API.
type runtimeReport struct {
	ID       string            `json:"id"`
	SiteID   string            `json:"site_id"`
	Revision int64             `json:"revision"`
	Metrics  *runtimeMetrics   `json:"metrics,omitempty"`
	Logs     *proxy.AccessPage `json:"logs,omitempty"`
	Failure  string            `json:"failure,omitempty"`
}

const reportLimit = 256 << 10

// FleetRuntimeReport is called only by the managed node's background worker.
func (s *Server) FleetRuntimeReport(ctx context.Context, q model.FleetRuntimeQuery) (any, error) {
	if s.fleetManaged.Load() == nil || q.SiteID == "" || q.ID == "" || len(q.Keyword) > 512 ||
		q.Logs && (q.Limit < 1 || q.Limit > 100 || q.Status != 0 && (q.Status < 100 || q.Status > 599)) {
		return nil, errors.New("invalid runtime query")
	}
	// A rejected first snapshot must not expose pre-join local sites or logs.
	s.write.Lock()
	out := runtimeReport{ID: q.ID, SiteID: q.SiteID, Revision: s.fleetApplied.Load()}
	site, err := s.Store.Site(q.SiteID)
	if err != nil || !isLocalSite(site) || out.Revision == 0 {
		out.Failure = "unavailable"
	} else if !q.Logs {
		out.Metrics = s.metricsForSite(site, false)
	} else if site.Stream != nil {
		out.Failure = "logs"
	}
	s.write.Unlock()
	if q.Logs && out.Failure == "" {
		page, err := s.proxy.RemoteAccessLogs(ctx, s.Store.DataDir(), site.ID, q.Keyword, q.Status, q.Limit, q.LogWindow)
		if err != nil {
			out.Failure = "logs"
		} else {
			out.Logs = &page
		}
	}
	// Truncate the oldest rows before transport, including JSON escaping.
	for {
		data, err := json.Marshal(out)
		if err != nil {
			return nil, err
		}
		if len(data) <= reportLimit {
			return out, nil
		}
		if out.Logs != nil && len(out.Logs.Items) > 0 {
			out.Logs.Trim(len(out.Logs.Items) / 2)
			out.Logs.Limited = true
		} else if out.Metrics != nil && len(out.Metrics.Origins) > 0 {
			out.Metrics.Origins = out.Metrics.Origins[:len(out.Metrics.Origins)/2]
			out.Metrics.Limited = true
		} else {
			return nil, errors.New("runtime report too large")
		}
	}
}

func (s *Server) receiveRuntime(r *http.Request, node model.FleetNode) (any, error) {
	r.Body = http.MaxBytesReader(nil, r.Body, reportLimit)
	var report runtimeReport
	if err := decode(r, &report); err != nil {
		return nil, err
	}
	if report.ID == "" || report.SiteID == "" || report.Revision < 0 {
		return nil, bad("invalid runtime report")
	}
	site, err := s.Store.Site(report.SiteID)
	if err != nil || !assignedTo(site, node.ID) {
		return nil, bad("invalid runtime target")
	}
	now := time.Now().UTC()
	reg := &s.runtimeReports
	reg.mu.Lock()
	defer reg.mu.Unlock()
	for k, e := range reg.entries {
		if k.node != node.ID || k.site != site.ID || k.stamp != site.UpdatedAt.UnixNano() || e.requestID != report.ID || !e.expires.After(now) || now.Sub(e.sent) > 20*time.Second {
			continue
		}
		if report.Failure != "" {
			if report.Failure != "unavailable" && report.Failure != "logs" || report.Metrics != nil || report.Logs != nil {
				return nil, bad("invalid runtime failure")
			}
		} else if report.Revision == 0 || (report.Logs != nil) != k.logs || (report.Metrics != nil) == k.logs {
			return nil, bad("invalid runtime payload")
		}
		if m := report.Metrics; m != nil && (len(m.Listeners) > 512 || len(m.Origins) > 128) {
			return nil, bad("too many runtime records")
		}
		if page := report.Logs; page != nil {
			if len(page.Items) > k.limit {
				return nil, bad("too many access records")
			}
			for i := range page.Items {
				if k.DetailID != "" && page.Items[i].ID != k.DetailID {
					return nil, bad("access record mismatch")
				}
				page.Items[i].RedactRemote(k.DetailID)
			}
		}
		e.requestID = ""
		e.result = &report
		e.sampled = now
		return struct{}{}, nil
	}
	return nil, &clientError{http.StatusConflict, "runtime query expired"}
}
