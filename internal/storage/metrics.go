package storage

import "time"

// Read only policy counts, never the retained traffic or event history.
func (s *Store) MetricGauges(now time.Time) (sites, bans int, err error) {
	err = s.db.QueryRow(`SELECT (SELECT COUNT(*) FROM sites),
	(SELECT COALESCE(SUM(entry_count),0) FROM ip_feeds WHERE enabled=1) +
	(SELECT COUNT(*) FROM ip_rules WHERE json_extract(data,'$.list_type')='blacklist'
	AND (json_extract(data,'$.expires_at') IS NULL OR julianday(json_extract(data,'$.expires_at'))>julianday(?)))`, now.UTC().Format(time.RFC3339Nano)).Scan(&sites, &bans)
	return
}
