package storage

import (
	"database/sql"
	"time"

	"mogate/internal/engine/geoip"
	"mogate/internal/engine/ipfilter"
	"mogate/internal/model"
)

var engineLabels = map[string]string{
	"vibeguard": "Vibe 加固", "apishield": "API Shield", "geo": "GeoIP", "dlp": "数据防泄漏", "challenge": "人机验证",
	"semantic": "墨关语义", "coraza": "Coraza WAF", "crowdsec": "CrowdSec", "cc": "CC 防护", "openappsec": "open-appsec ML", "ipfilter": "IP 黑名单", "custom": "自定义规则",
}

// Overview combines per-minute traffic with the event breakdown. A request
// counted in observe mode contributes to events but never to blocked traffic.
func (s *Store) Overview(since time.Time) (model.Overview, error) {
	return s.OverviewForNode(since, "")
}

// OverviewForNode scopes each event breakdown to the requested node.
// Only the local proxy records request buckets. Remote attack events alone
// cannot tell us total requests, block rate or average request latency.
func (s *Store) OverviewForNode(since time.Time, nodeID string) (model.Overview, error) {
	var out model.Overview
	var totalNS int64
	var err error
	kpi := &out.KPI
	out.Timeline = []model.Bucket{}
	if nodeID == "" || nodeID == "local" {
		out.Timeline, err = queryRows(s, `SELECT minute,SUM(requests),SUM(blocked),SUM(latency_ns)
       FROM metric_buckets WHERE minute>=? GROUP BY minute ORDER BY minute`,
			func(rows *sql.Rows, b *model.Bucket) error {
				var start, latencyNS int64
				if err := rows.Scan(&start, &b.Requests, &b.Blocked, &latencyNS); err != nil {
					return err
				}
				b.Timestamp = time.Unix(start, 0).UTC()
				kpi.TotalRequests += b.Requests
				kpi.BlockedRequests += b.Blocked
				totalNS += latencyNS
				return nil
			}, minuteOf(since))
		if err != nil {
			return out, err
		}
		if kpi.TotalRequests != 0 {
			kpi.BlockRate = 100 * float64(kpi.BlockedRequests) / float64(kpi.TotalRequests)
			kpi.AvgLatencyMS = float64(totalNS) / float64(time.Millisecond) / float64(kpi.TotalRequests)
		}
	}
	from, args := scopeEvents(" FROM attack_events WHERE timestamp>=?", []any{since.UnixNano()}, nodeID)
	err = s.db.QueryRow("SELECT COUNT(DISTINCT client_ip)"+from+" AND client_ip<>''", args...).Scan(&kpi.UniqueAttackIPs)
	if err != nil {
		return out, err
	}
	out.AttackTypes, err = queryRows(s, `SELECT attack_type,SUM(repeat_count)`+from+`
        GROUP BY attack_type ORDER BY 2 DESC,1`, func(rows *sql.Rows, a *model.AttackCount) error {
		return rows.Scan(&a.Type, &a.Count)
	}, args...)
	if err != nil {
		return out, err
	}
	out.EngineBreakdown, err = queryRows(s, `SELECT engine,SUM(repeat_count)`+from+`
        GROUP BY engine ORDER BY 2 DESC,1`, func(rows *sql.Rows, e *model.EngineCount) error {
		if err := rows.Scan(&e.Engine, &e.Count); err != nil {
			return err
		}
		e.Label = engineLabels[e.Engine]
		if e.Label == "" {
			e.Label = e.Engine
		}
		return nil
	}, args...)
	if err != nil {
		return out, err
	}
	out.TopPaths, err = queryRows(s, `SELECT site_name,substr(uri,1,instr(uri||'?','?')-1),SUM(repeat_count)`+from+` GROUP BY site_id,2 ORDER BY 3 DESC,1,2 LIMIT 10`, func(rows *sql.Rows, p *model.TopPath) error {
		return rows.Scan(&p.SiteName, &p.Path, &p.Count)
	}, args...)
	if err != nil {
		return out, err
	}
	out.GeoDistribution, err = queryRows(s, `SELECT country,SUM(repeat_count)`+from+` AND country<>''
        GROUP BY country ORDER BY 2 DESC,1`, func(rows *sql.Rows, g *model.Geo) error {
		if err := rows.Scan(&g.Code, &g.Count); err != nil {
			return err
		}
		g.Name = geoip.CountryName(g.Code)
		return nil
	}, args...)
	if err != nil {
		return out, err
	}
	rules, err := s.IPRules()
	if err != nil {
		return out, err
	}
	now := time.Now()
	for _, r := range rules {
		if r.ListType == "blacklist" && (r.ExpiresAt == nil || r.ExpiresAt.After(now)) {
			kpi.ActiveBans++
		}
	}
	var filter ipfilter.Filter
	if err = filter.Reload(rules); err != nil {
		return out, err
	}
	out.TopIPs, err = queryRows(s, `SELECT client_ip,country,SUM(repeat_count),max(timestamp)`+from+` AND client_ip<>'' GROUP BY client_ip ORDER BY 3 DESC,1 LIMIT 10`,
		func(rows *sql.Rows, ip *model.TopIP) error {
			var last int64
			if err := rows.Scan(&ip.IP, &ip.Country, &ip.Count, &last); err != nil {
				return err
			}
			ip.LastSeen = time.Unix(0, last).UTC()
			rule, ok := filter.Match(ip.IP)
			ip.Banned = ok && rule.ListType == "blacklist"
			return nil
		}, args...)
	return out, err
}

// EngineStats aggregates only the measured latency of recorded events.
func (s *Store) EngineStats(since time.Time) (map[string]model.EngineStatus, error) {
	rows, err := s.db.Query("SELECT engine,SUM(repeat_count),SUM(latency_ms*repeat_count)/SUM(repeat_count) FROM attack_events WHERE timestamp>=? GROUP BY engine", since.UnixNano())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string]model.EngineStatus)
	for rows.Next() {
		var v model.EngineStatus
		if err := rows.Scan(&v.ID, &v.Hits24h, &v.AvgLatencyMS); err != nil {
			return nil, err
		}
		result[v.ID] = v
	}
	return result, rows.Err()
}
