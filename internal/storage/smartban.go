package storage

import (
	"database/sql"
	"encoding/json"
	"time"

	"mogate/internal/model"
)

const smartBanSchema = `
CREATE TABLE IF NOT EXISTS smart_bans (
 site_id TEXT NOT NULL, ip TEXT NOT NULL, changed INTEGER NOT NULL, data TEXT NOT NULL,
 PRIMARY KEY(site_id,ip)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS smart_ban_age ON smart_bans(changed);`

func (s *Store) SmartBans() ([]model.SmartBan, error) {
	cutoff := time.Now().Add(-30 * 24 * time.Hour).UnixMilli()
	if _, err := s.db.Exec("DELETE FROM smart_bans WHERE changed<=?", cutoff); err != nil {
		return nil, err
	}
	return queryRows(s, "SELECT data FROM smart_bans ORDER BY changed DESC", func(rows *sql.Rows, b *model.SmartBan) error {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return err
		}
		return json.Unmarshal([]byte(raw), b)
	})
}

func (s *Store) SaveSmartBans(updates []model.SmartBan) error {
	return s.saveSmartBans(updates, nil)
}

func (s *Store) PromoteSmartBan(b model.SmartBan, rule model.IPRule) error {
	return s.saveSmartBans([]model.SmartBan{b}, &rule)
}

func (s *Store) saveSmartBans(updates []model.SmartBan, rule *model.IPRule) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("DELETE FROM smart_bans WHERE changed<=?", time.Now().Add(-30*24*time.Hour).UnixMilli()); err != nil {
		return err
	}
	for _, b := range updates {
		raw, err := json.Marshal(b)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(`INSERT INTO smart_bans(site_id,ip,changed,data) VALUES(?,?,?,?)
 ON CONFLICT(site_id,ip) DO UPDATE SET changed=excluded.changed,data=excluded.data`, b.SiteID, b.IP, b.Changed, string(raw)); err != nil {
			return err
		}
	}
	if rule != nil {
		if err = put(tx, "ip_rules", rule.ID, *rule); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SmartSites loads policy scope without scanning 24 hours of traffic per heartbeat.
func (s *Store) SmartSites() ([]model.Site, error) {
	return queryRows(s, `SELECT id,COALESCE(json_extract(data,'$.node_id'),''),json_extract(data,'$.mode'),json_extract(data,'$.enabled')
 FROM sites WHERE json_extract(data,'$.smart_ban')=1`, func(rows *sql.Rows, v *model.Site) error {
		return rows.Scan(&v.ID, &v.NodeID, &v.Mode, &v.Enabled)
	})
}
