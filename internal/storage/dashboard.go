package storage

import (
	"database/sql"
	"net/netip"
	"strings"
	"time"

	"mogate/internal/engine/geoip"
	"mogate/internal/engine/ipfilter"
	"mogate/internal/model"
)

var engineLabels = map[string]string{
	"botmonitor": "行为反爬", "trap": "陷阱路径",
	"smartban": "智能封禁", "vibeguard": "Vibe 加固", "apishield": "API Shield", "geo": "GeoIP", "dlp": "数据防泄漏", "challenge": "人机验证",
	"semantic": "墨关语义", "coraza": "Coraza WAF", "crowdsec": "CrowdSec", "cc": "CC 防护", "openappsec": "open-appsec ML", "ipfilter": "IP 黑名单", "custom": "自定义规则",
}

// Overview combines per-minute traffic with the event breakdown. A request
// counted in observe mode contributes to events but never to blocked traffic.
func (s *Store) Overview(since time.Time) (model.Overview, error) {
	return s.OverviewForNode(since, "")
}

// OverviewForNode uses the same deployment scope for traffic and events.
// Observed attacks remain separate from requests actually blocked.
func (s *Store) OverviewForNode(since time.Time, nodeID string) (model.Overview, error) {
	var out model.Overview
	if err := s.overviewTraffic(&out, since, nodeID); err != nil {
		return out, err
	}
	var err error
	kpi := &out.KPI
	from, args := scopeEvents(" FROM attack_events WHERE timestamp>=?", []any{since.UnixNano()}, nodeID)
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
	out.TopPaths, err = queryRows(s, `SELECT site_id, site_name,substr(uri,1,instr(uri||'?','?')-1),SUM(repeat_count)`+from+` GROUP BY site_id,3 ORDER BY 4 DESC,2,3 LIMIT 10`, func(rows *sql.Rows, p *model.TopPath) error {
		return rows.Scan(&p.SiteID, &p.SiteName, &p.Path, &p.Count)
	}, args...)
	if err != nil {
		return out, err
	}
	out.GeoDistribution, err = queryRows(s, `SELECT COALESCE(NULLIF(upper(country),''),'ZZ'),SUM(repeat_count)`+from+`
        GROUP BY 1 ORDER BY 2 DESC,1`, func(rows *sql.Rows, g *model.Geo) error {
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
	// Derive the distinct count and ranking from the same grouped samples.
	// Self-tests always have a loopback source. A path or request header
	// alone must never hide an external event, including in older databases.
	rows, err := s.db.Query(`SELECT client_ip,country,SUM(repeat_count),max(timestamp)`+from+
		` AND client_ip<>'' GROUP BY client_ip ORDER BY 3 DESC,1`, args...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	out.TopIPs = make([]model.TopIP, 0, 10)
	for rows.Next() {
		var ip model.TopIP
		var last int64
		if err := rows.Scan(&ip.IP, &ip.Country, &ip.Count, &last); err != nil {
			return out, err
		}
		addr, _ := netip.ParseAddr(strings.TrimSpace(ip.IP))
		if addr.Unmap().IsLoopback() {
			out.ExcludedIPHits += ip.Count
			continue
		}
		kpi.UniqueAttackIPs++
		if len(out.TopIPs) < 10 {
			ip.LastSeen = time.Unix(0, last).UTC()
			rule, ok := filter.Match(ip.IP)
			ip.Banned = ok && rule.ListType == "blacklist"
			out.TopIPs = append(out.TopIPs, ip)
		}
	}
	return out, rows.Err()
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
