package storage

import (
	"encoding/json"
	"time"

	"mogate/internal/model"
)

// A heartbeat alone does not prove that per-site counters are available.
// Pin the contributing node IDs once for QPS, totals and the time series.
type trafficScope struct {
	ready   map[string]bool
	missing int
	qps     float64
}

func (s *Store) trafficScope(nodeID string, now time.Time) (trafficScope, error) {
	var scope trafficScope
	if nodeID == "local" {
		return scope, nil
	}
	cutoff := now.Add(-45 * time.Second).UnixNano()
	rows, err := s.db.Query(`SELECT n.id,n.qps, COALESCE(n.last_seen_at >= ? AND t.reported_at >= ?
  AND t.revision=(`+policyRevisionSQL+`),0)
  FROM fleet_nodes n LEFT JOIN fleet_traffic_state t ON n.id=t.node_id
  WHERE ?='' OR n.id=?`, cutoff, cutoff, nodeID, nodeID)
	if err != nil {
		return scope, err
	}
	defer rows.Close()
	scope.ready = make(map[string]bool)
	for rows.Next() {
		var id string
		var qps float64
		var ok bool
		if err := rows.Scan(&id, &qps, &ok); err != nil {
			return scope, err
		}
		if !ok {
			scope.missing++
			continue
		}
		scope.ready[id] = true
		scope.qps += qps
	}
	if nodeID != "" && !scope.ready[nodeID] {
		scope.missing = 1
	}
	return scope, rows.Err()
}

func (scope trafficScope) ids() string {
	ids := make([]string, 0, len(scope.ready))
	for id := range scope.ready {
		ids = append(ids, id)
	}
	data, _ := json.Marshal(ids)
	return string(data)
}

func (scope trafficScope) state(requests int64) string {
	if scope.missing == 0 {
		return "ready"
	}
	if len(scope.ready) == 0 && requests == 0 {
		return "unavailable"
	}
	return "partial"
}

// SiteTraffic is response-only. Neither freshness nor hub totals belong in
// the portable site policy or in snapshots sent back to the agents.
type SiteTraffic struct {
	model.Site
	TrafficState string `json:"traffic_state"`
}

func (s *Store) SitesWithTraffic(target string) ([]SiteTraffic, error) {
	now := time.Now()
	sites, err := s.Sites()
	if err != nil {
		return nil, err
	}
	scope, err := s.trafficScope("", now)
	if err != nil {
		return nil, err
	}
	type pair struct{ node, site string }
	type totals struct{ requests, blocked int64 }
	sums := make(map[pair]totals)
	if len(scope.ready) > 0 {
		rows, err := s.db.Query(`SELECT node_id,site_id,SUM(requests),SUM(blocked) FROM fleet_traffic
     WHERE node_id IN (SELECT value FROM json_each(?)) AND minute BETWEEN ? AND ?
     GROUP BY node_id,site_id`, scope.ids(), minuteOf(now.Add(-24*time.Hour)), minuteOf(now))
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var k pair
			var v totals
			if err = rows.Scan(&k.node, &k.site, &v.requests, &v.blocked); err != nil {
				return nil, err
			}
			sums[k] = v
			all := pair{"*", k.site}
			prev := sums[all]
			sums[all] = totals{prev.requests + v.requests, prev.blocked + v.blocked}
		}
		if err = rows.Err(); err != nil {
			return nil, err
		}
	}
	result := make([]SiteTraffic, len(sites))
	for i, site := range sites {
		state := "ready"
		node := site.NodeID
		if node == "*" && target != "" {
			node = target
		}
		switch node {
		case "", "local":
			// Sites already populated counts recorded by this local proxy.
		case "*":
			v := sums[pair{node, site.ID}]
			site.Requests24h += v.requests
			site.Blocked24h += v.blocked
			state = scope.state(site.Requests24h)
		default:
			v := sums[pair{node, site.ID}]
			site.Requests24h, site.Blocked24h = v.requests, v.blocked
			if !scope.ready[node] {
				state = "unavailable"
			}
		}
		result[i] = SiteTraffic{Site: site, TrafficState: state}
	}
	return result, nil
}

func (s *Store) overviewTraffic(out *model.Overview, since time.Time, nodeID string) error {
	now := time.Now()
	scope, err := s.trafficScope(nodeID, now)
	if err != nil {
		return err
	}
	local := nodeID == "" || nodeID == "local"
	var latency float64
	k := &out.KPI
	// Read counters and their optional timing sidecars in one SQLite snapshot.
	// Merge raw bins before computing percentiles, across both sites and nodes.
	rows, err := s.db.Query(`
 SELECT m.minute,m.requests,m.blocked,m.latency_ns,t.data
 FROM metric_buckets m LEFT JOIN request_timing t ON t.node_id='' AND t.minute=m.minute AND t.site_id=m.site_id
 WHERE ? AND m.minute BETWEEN ? AND ?
 UNION ALL
 SELECT f.minute,f.requests,f.blocked,f.latency_ns,t.data
 FROM fleet_traffic f LEFT JOIN request_timing t USING(node_id,minute,site_id)
 WHERE f.node_id IN (SELECT value FROM json_each(?)) AND f.minute BETWEEN ? AND ?
 ORDER BY 1`, local, minuteOf(since), minuteOf(now), scope.ids(), minuteOf(since), minuteOf(now))
	if err != nil {
		return err
	}
	defer rows.Close()
	totals := timingTotals{}
	out.Timeline = []model.Bucket{}
	for rows.Next() {
		var minute, requests, blocked, ns int64
		var raw []byte
		if err := rows.Scan(&minute, &requests, &blocked, &ns, &raw); err != nil {
			return err
		}
		if raw != nil {
			var t model.TimingBucket
			if err := json.Unmarshal(raw, &t); err != nil {
				return err
			}
			totals.add(&t)
		}
		n := len(out.Timeline)
		if n == 0 || out.Timeline[n-1].Timestamp.Unix() != minute {
			out.Timeline = append(out.Timeline, model.Bucket{Timestamp: time.Unix(minute, 0).UTC()})
		}
		b := &out.Timeline[len(out.Timeline)-1]
		b.Requests += requests
		b.Blocked += blocked
		k.TotalRequests += requests
		k.BlockedRequests += blocked
		latency += float64(ns)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	out.Timing = totals.summary()
	k.QPS = scope.qps
	k.MinuteAt = now.UTC().Truncate(time.Minute).Add(-time.Minute)
	for _, point := range out.Timeline {
		if point.Timestamp.After(k.MinuteAt) {
			continue
		}
		rate := float64(point.Requests) / 60
		if point.Timestamp.Equal(k.MinuteAt) {
			k.MinuteQPS = rate
		}
		k.PeakMinuteQPS = max(k.PeakMinuteQPS, rate)
	}
	out.TrafficState = scope.state(k.TotalRequests)
	if k.TotalRequests > 0 {
		k.BlockRate = 100 * float64(k.BlockedRequests) / float64(k.TotalRequests)
		k.AvgLatencyMS = latency / float64(time.Millisecond) / float64(k.TotalRequests)
	}
	return nil
}
