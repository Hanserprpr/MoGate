package storage

import (
	"context"
	"encoding/json"
	"errors"

	"mogate/internal/model"
)

// LocalTrafficPage walks the local proxy's minute counters newest-first.
// The active snapshot replaces sites atomically but preserves metric_buckets.
// Exclude past assignments, and never re-export another node's reports.
func (s *Store) LocalTrafficPage(ctx context.Context, since, before int64, beforeSite string, limit int) ([]model.FleetTrafficBucket, error) {
	if limit < 1 || limit > 513 {
		return nil, errors.New("invalid traffic page limit")
	}
	rows, err := s.db.QueryContext(ctx, `
 SELECT minute,site_id,requests,blocked,latency_ns,
 (SELECT data FROM request_timing t WHERE t.node_id='' AND t.minute=m.minute AND t.site_id=m.site_id)
 FROM metric_buckets m
 WHERE minute >= ? AND (minute,site_id) < (?,?)
 AND site_id IN (SELECT id FROM sites WHERE COALESCE(json_extract(data,'$.node_id'),'') IN ('','local','*'))
 ORDER BY minute DESC,site_id DESC LIMIT ?`, since, before, beforeSite, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.FleetTrafficBucket, 0)
	for rows.Next() {
		var b model.FleetTrafficBucket
		var raw []byte
		if err := rows.Scan(&b.Minute, &b.SiteID, &b.Requests, &b.Blocked, &b.LatencyNS, &raw); err != nil {
			return nil, err
		}
		if raw != nil {
			if err := json.Unmarshal(raw, &b.Timing); err != nil {
				return nil, err
			}
		}
		out = append(out, b)
	}
	return out, rows.Err()
}
