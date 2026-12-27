package storage

import (
	"database/sql"
	"encoding/json"

	"mogate/internal/engine/feeds"
)

func (s *Store) Feeds(entries bool) ([]feeds.Feed, error) {
	column := "''"
	if entries {
		column = "entries"
	}
	return queryRows(s, "SELECT id,name,url,enabled,interval_hours,entry_count,last_sync,last_error,"+column+" FROM ip_feeds ORDER BY id", func(rows *sql.Rows, v *feeds.Feed) error {
		var raw []byte
		if err := rows.Scan(&v.ID, &v.Name, &v.URL, &v.Enabled, &v.IntervalHours, &v.EntryCount, &v.LastSync, &v.LastError, &raw); err != nil {
			return err
		}
		if entries {
			return json.Unmarshal(raw, &v.Entries)
		}
		return nil
	})
}

func (s *Store) SaveFeed(v feeds.Feed) error {
	raw, err := json.Marshal(v.Entries)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO ip_feeds(id,name,url,enabled,interval_hours,entry_count,last_sync,last_error,entries)
	 VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name,url=excluded.url,enabled=excluded.enabled,
	 interval_hours=excluded.interval_hours,entry_count=excluded.entry_count,last_sync=excluded.last_sync,
	 last_error=excluded.last_error,entries=excluded.entries`, v.ID, v.Name, v.URL, v.Enabled, v.IntervalHours, len(v.Entries), v.LastSync, v.LastError, string(raw))
	return err
}

func (s *Store) DeleteFeed(id string) error { return s.remove("ip_feeds", id) }

func (s *Store) SetFeedError(id, message string) error {
	return changed(s.db.Exec("UPDATE ip_feeds SET last_error=? WHERE id=?", message, id))
}
