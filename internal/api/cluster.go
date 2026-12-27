package api

import (
	"net/http"
	"strings"

	"mogate/internal/cluster"
	"mogate/internal/model"
)

// Called only under write after configuration has been validated and saved.
func (s *Server) configureServices(v model.Settings) {
	s.alerts.configure(v)
	s.Hub.EnableMetrics(v.PrometheusEnabled)
	old := s.cluster.Load()
	if old.Matches(v.Cluster) || old == nil && !v.Cluster.Enabled {
		return
	}
	old.Close()
	next := cluster.Start(v.Cluster, s.Store.Closing(), s.Store.IPRules, s.Reload)
	s.pipeline.SetCluster(next)
	s.cluster.Store(next)
}

func (s *Server) clusterStatus(*http.Request) (any, error) {
	if c := s.cluster.Load(); c != nil {
		return c.Status(), nil
	}
	s.alerts.mu.Lock()
	defer s.alerts.mu.Unlock()
	return cluster.Status{NodeID: s.alerts.settings.Cluster.NodeID}, nil
}

// Classify routes once, when registering the mux.
func changesPolicy(method, path string) bool {
	if method == "GET" || strings.HasSuffix(path, "-preview") {
		return false
	}
	switch path {
	case "/engines/test", "/engines/openappsec/ingest", "/sites/{id}/waiting-room/clear", "/sites/{id}/cache/clear":
		return false
	case "/system/settings", "/system/backup/import":
		return true
	}
	group, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	switch group {
	case "sites", "rules", "events", "engines", "api-shield", "emergency":
		return true
	}
	return false
}
