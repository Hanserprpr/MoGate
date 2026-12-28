package api

import (
	"crypto/subtle"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"mogate/internal/model"
)

func (s *Server) serviceSettings() model.Settings {
	s.alerts.mu.Lock()
	defer s.alerts.mu.Unlock()
	return s.alerts.settings
}

var escapeLabel = strings.NewReplacer("\\", "\\\\", "\n", "\\n", `"`, `\"`)

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	cfg := s.serviceSettings()
	if !cfg.PrometheusEnabled || r.Method != "GET" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if cfg.PrometheusToken != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+cfg.PrometheusToken)) != 1 {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	sites, bans, err := s.Store.MetricGauges(time.Now())
	if err != nil {
		http.Error(w, "metrics unavailable", 503)
		return
	}
	active, err := s.activeSmart("local")
	if err != nil {
		http.Error(w, "metrics unavailable", 503)
		return
	}
	bans += len(active)
	requests, blocked := s.Hub.Counters()
	health := s.Hub.Health(0)
	var rows []string
	for k, n := range blocked {
		rows = append(rows, fmt.Sprintf("mogate_blocked_total{engine=\"%s\",attack_type=\"%s\"} %d\n", escapeLabel.Replace(k.Engine), escapeLabel.Replace(k.AttackType), n))
	}
	if len(rows) == 0 {
		rows = []string{"mogate_blocked_total{engine=\"\",attack_type=\"\"} 0\n"}
	}
	slices.Sort(rows)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintf(w, `# TYPE mogate_requests_total counter
mogate_requests_total %d
# TYPE mogate_blocked_total counter
%s# TYPE mogate_active_bans gauge
mogate_active_bans %d
# TYPE mogate_sites_total gauge
mogate_sites_total %d
# TYPE mogate_process_rss_bytes gauge
mogate_process_rss_bytes %.0f
# TYPE mogate_goroutines gauge
mogate_goroutines %d
# TYPE mogate_uptime_seconds gauge
mogate_uptime_seconds %d
`, requests, strings.Join(rows, ""), bans, sites, health.ProcessRSSMB*(1<<20), health.Goroutines, health.UptimeSeconds)
}
