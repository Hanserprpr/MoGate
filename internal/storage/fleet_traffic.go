package storage

import (
	"errors"
	"time"

	"mogate/internal/model"
)

// Additive telemetry tables keep the v11 configuration schema readable by
// older agents during a rolling upgrade. SQLite foreign keys are connection
// scoped and not enabled by older binaries, so use a trigger for revocation.
const fleetTrafficSchema = `
CREATE TABLE IF NOT EXISTS fleet_traffic (
    node_id TEXT NOT NULL, site_id TEXT NOT NULL, minute INTEGER NOT NULL,
    requests INTEGER NOT NULL, blocked INTEGER NOT NULL, latency_ns INTEGER NOT NULL,
    PRIMARY KEY (node_id,minute,site_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS fleet_traffic_minute ON fleet_traffic(minute);
CREATE TABLE IF NOT EXISTS fleet_traffic_state (
    node_id TEXT PRIMARY KEY, reported_at INTEGER NOT NULL, revision INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS fleet_traffic_revoke AFTER DELETE ON fleet_nodes
BEGIN
    DELETE FROM fleet_traffic WHERE node_id=OLD.id;
    DELETE FROM fleet_traffic_state WHERE node_id=OLD.id;
END;`

var ErrInvalidFleetTraffic = errors.New("invalid fleet traffic report")

func fleetTrafficCutoff(now time.Time, retentionDays int) int64 {
	cutoff := minuteOf(now.Add(-7 * 24 * time.Hour))
	if retentionDays > 0 {
		cutoff = max(cutoff, minuteOf(now.AddDate(0, 0, -retentionDays)))
	}
	return cutoff
}

// SaveFleetTraffic accepts absolute per-minute counters. An out-of-order
// snapshot can neither inflate the totals nor overwrite a newer sample.
func (s *Store) SaveFleetTraffic(nodeID string, report model.FleetTrafficReport, now time.Time) error {
	if nodeID == "" || nodeID == "local" || nodeID == "*" || report.Revision <= 0 ||
		len(report.Buckets) > 512 || len(report.Buckets) == 0 && !report.Complete {
		return ErrInvalidFleetTraffic
	}
	current := minuteOf(now)
	for _, b := range report.Buckets {
		if b.SiteID == "" || len(b.SiteID) > 512 || b.Minute%60 != 0 ||
			b.Minute <= 0 || b.Minute > current+60 ||
			b.Requests < 0 || b.Requests > 1_000_000_000 || b.Blocked < 0 || b.Blocked > b.Requests ||
			b.LatencyNS < 0 || b.LatencyNS > 100_000_000_000_000_000 || b.Requests == 0 && b.LatencyNS != 0 || !validTiming(b) {
			return ErrInvalidFleetTraffic
		}
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var retention int
	err = tx.QueryRow(`SELECT COALESCE((SELECT json_extract(data,'$.log_retention_days')
	    FROM system_settings WHERE id='settings'),0)
	    FROM fleet_state WHERE id='hub' AND policy_revision=? AND EXISTS(SELECT 1 FROM fleet_nodes WHERE id=?)`,
		report.Revision, nodeID).Scan(&retention)
	if errors.Is(err, ErrNotFound) {
		return ErrInvalidFleetTraffic
	}
	if err != nil {
		return err
	}
	cutoff := fleetTrafficCutoff(now, retention)
	owned := make(map[string]bool)
	for _, b := range report.Buckets {
		if !owned[b.SiteID] {
			var ok bool
			err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM sites WHERE id=?
			    AND json_extract(data,'$.node_id') IN (?, '*'))`, b.SiteID, nodeID).Scan(&ok)
			if err != nil {
				return err
			}
			if !ok {
				return ErrInvalidFleetTraffic
			}
			owned[b.SiteID] = true
		}
		// Skip rows aged out during backfill or beyond the hub's retention.
		if b.Minute < cutoff || b.Requests == 0 {
			continue
		}
		res, err := tx.Exec(`INSERT INTO fleet_traffic (node_id,minute,site_id,requests,blocked,latency_ns)
		    VALUES(?,?,?,?,?,?) ON CONFLICT(node_id,minute,site_id) DO UPDATE SET
		    requests=excluded.requests,blocked=excluded.blocked,latency_ns=excluded.latency_ns
		    WHERE excluded.requests>requests AND excluded.blocked>=blocked AND excluded.latency_ns>=latency_ns`,
			nodeID, b.Minute, b.SiteID, b.Requests, b.Blocked, b.LatencyNS)
		if err != nil {
			return err
		}
		if b.Timing != nil {
			changed, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if changed > 0 {
				if err = writeTiming(tx, nodeID, minute{b.Minute, b.SiteID}, b.Timing); err != nil {
					return err
				}
			}
		}
	}
	// An empty completed report confirms measured zero traffic. A partial
	// upload cannot establish freshness for all the node's sites.
	if report.Complete {
		_, err = tx.Exec(`INSERT INTO fleet_traffic_state (node_id,reported_at,revision) VALUES(?,?,?)
		    ON CONFLICT(node_id) DO UPDATE SET reported_at=MAX(reported_at,excluded.reported_at),revision=excluded.revision`,
			nodeID, now.UnixNano(), report.Revision)
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}
