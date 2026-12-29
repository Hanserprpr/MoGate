package storage

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"mogate/internal/model"
)

// Config documents are always replaced as a unit. Table names here and below
// are package constants, never supplied by API callers.
type executor interface {
	Exec(string, ...any) (sql.Result, error)
}

func put(db executor, table, id string, v any) error {
	if id == "" {
		return errors.New("empty record ID")
	}
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = db.Exec("INSERT INTO "+table+"(id,data) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data", id, string(data))
	return err
}

func (s *Store) get(table, id string, dest any) error {
	var data []byte
	if err := s.db.QueryRow("SELECT data FROM "+table+" WHERE id=?", id).Scan(&data); err != nil {
		return err
	}
	return json.Unmarshal(data, dest)
}

func list[T any](s *Store, table string) ([]T, error) {
	return listFrom[T](s.db, table)
}

func listFrom[T any](db queryer, table string) ([]T, error) {
	return queryRowsFrom(db, "SELECT data FROM "+table+" ORDER BY rowid", func(rows *sql.Rows, v *T) error {
		var data []byte
		if err := rows.Scan(&data); err != nil {
			return err
		}
		return json.Unmarshal(data, v)
	})
}

func changed(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

func (s *Store) remove(table, id string) error {
	return changed(s.db.Exec("DELETE FROM "+table+" WHERE id=?", id))
}

func (s *Store) User(username string) (model.User, error) {
	var u model.User
	err := s.db.QueryRow("SELECT username,role,password_hash,totp_enabled,totp_secret,must_change_password FROM users WHERE username=?", username).Scan(&u.Username, &u.Role, &u.PasswordHash, &u.TOTPEnabled, &u.TOTPSecret, &u.MustChangePassword)
	return u, err
}

// A concurrent local reset must not be overwritten by an earlier login.
func (s *Store) UpdatePassword(u model.User, hash string) error {
	return changed(s.db.Exec("UPDATE users SET password_hash=?,must_change_password=0 WHERE username=? AND password_hash=?", hash, u.Username, u.PasswordHash))
}

func (s *Store) Site(id string) (model.Site, error) {
	var v model.Site
	err := s.get("sites", id, &v)
	if err == nil {
		model.NormalizeSite(&v)
	}
	return v, err
}

func (s *Store) Sites() ([]model.Site, error) {
	return queryRows(s, `SELECT sites.data,COALESCE(m.requests,0),COALESCE(m.blocked,0)
        FROM sites LEFT JOIN (
            SELECT site_id,SUM(requests) requests,SUM(blocked) blocked
            FROM metric_buckets WHERE minute>=? GROUP BY site_id
        ) m ON m.site_id=sites.id ORDER BY sites.rowid`, func(rows *sql.Rows, site *model.Site) error {
		var data []byte
		var requests, blocked int64
		if err := rows.Scan(&data, &requests, &blocked); err != nil {
			return err
		}
		if err := json.Unmarshal(data, site); err != nil {
			return err
		}
		model.NormalizeSite(site)
		site.Requests24h, site.Blocked24h = requests, blocked
		return nil
	}, minuteOf(time.Now().Add(-24*time.Hour)))
}

// WaitingRoomSites is a projection for the live console. Avoid loading keys,
// upstreams and 24-hour traffic buckets on each refresh.
func (s *Store) WaitingRoomSites() ([]model.Site, error) {
	return queryRows(s, `SELECT id, COALESCE(json_extract(data,'$.node_id'),''), waiting_room
		FROM sites WHERE json_extract(data,'$.enabled') = 1
		AND json_extract(data,'$.mode') <> 'bypass' AND json_extract(data,'$.stream') IS NULL
		AND json_extract(waiting_room,'$.enabled') = 1 ORDER BY rowid`, func(rows *sql.Rows, site *model.Site) error {
		var room []byte
		if err := rows.Scan(&site.ID, &site.NodeID, &room); err != nil {
			return err
		}
		site.Enabled = true
		return json.Unmarshal(room, &site.WaitingRoom)
	})
}

func (s *Store) SaveSite(site model.Site) error {
	return saveSite(s.db, site)
}
func saveSite(db executor, site model.Site) error {
	if site.Mode == "" {
		site.Mode = "protect"
	}
	if !model.ValidSiteMode(site.Mode) {
		return errors.New("invalid site mode")
	}
	model.NormalizeSite(&site)
	site.Requests24h, site.Blocked24h = 0, 0
	site.WaitingRoomStats = model.WaitingRoomStats{}
	if site.CertStatus == "" {
		site.CertStatus = "none"
	}
	if site.WaitingRoom == (model.WaitingRoomConfig{}) {
		site.WaitingRoom = model.DefaultWaitingRoom()
	}
	if site.DynamicEncrypt.ExcludePaths == nil && !site.DynamicEncrypt.Enabled && !site.DynamicEncrypt.EncryptJS && !site.DynamicEncrypt.AntiDebug {
		site.DynamicEncrypt = model.DefaultDynamicEncrypt()
	}
	return put(db, "sites", site.ID, site)
}
func (s *Store) DeleteSite(id string) error { return s.remove("sites", id) }

func (s *Store) IPRules() ([]model.IPRule, error) { return list[model.IPRule](s, "ip_rules") }
func (s *Store) SaveIPRule(v model.IPRule) error  { return put(s.db, "ip_rules", v.ID, v) }
func (s *Store) DeleteIPRule(id string) error     { return s.remove("ip_rules", id) }

func (s *Store) CustomRules() ([]model.CustomRule, error) {
	return list[model.CustomRule](s, "custom_rules")
}
func (s *Store) SaveCustomRule(v model.CustomRule) error { return put(s.db, "custom_rules", v.ID, v) }
func (s *Store) DeleteCustomRule(id string) error        { return s.remove("custom_rules", id) }

func (s *Store) CCRules() ([]model.CCRule, error) { return list[model.CCRule](s, "cc_rules") }
func (s *Store) SaveCCRule(v model.CCRule) error  { return put(s.db, "cc_rules", v.ID, v) }
func (s *Store) DeleteCCRule(id string) error     { return s.remove("cc_rules", id) }

func (s *Store) Settings() (model.Settings, error) {
	var v model.Settings
	err := s.get("system_settings", "settings", &v)
	if err == nil {
		model.NormalizeSettings(&v)
	}
	return v, err
}
func (s *Store) SaveSettings(v model.Settings) error {
	model.NormalizeSettings(&v)
	if err := put(s.db, "system_settings", "settings", v); err != nil {
		return err
	}
	s.SetAggregateWindow(v.EventAggregateWindowSec)
	return nil
}

func (s *Store) Groups() ([]model.CorazaGroup, error) {
	groups, err := list[model.CorazaGroup](s, "coraza_groups")
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT substr(rule_id,1,3),SUM(repeat_count) FROM attack_events
       WHERE engine='coraza' AND timestamp>=? GROUP BY 1`, time.Now().Add(-24*time.Hour).UnixNano())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hits := make(map[string]int64)
	for rows.Next() {
		var prefix string
		var n int64
		if err = rows.Scan(&prefix, &n); err != nil {
			return nil, err
		}
		hits[prefix] = n
	}
	for i := range groups {
		groups[i].Hits24h = hits[strings.TrimPrefix(groups[i].CRSFile, "REQUEST-")]
		if groups[i].ID == "protocol" {
			groups[i].Hits24h += hits["921"]
		}
	}
	return groups, rows.Err()
}

func (s *Store) SaveGroup(v model.CorazaGroup) error {
	v.Hits24h = 0
	return put(s.db, "coraza_groups", v.ID, v)
}
func (s *Store) Engine(name string, dest any) error {
	if c, ok := dest.(*model.OpenAppSecConfig); ok {
		// Older documents lack tier metadata. An omitted token also needs to
		// clear a previous value when the caller reuses a destination.
		var cfg model.OpenAppSecConfig
		if err := s.get("engine_configs", name, &cfg); err != nil {
			return err
		}
		cfg.UpdateToken("", false)
		*c = cfg
		return nil
	}
	return s.get("engine_configs", name, dest)
}

func (s *Store) SaveEngine(name string, v any) error { return put(s.db, "engine_configs", name, v) }
