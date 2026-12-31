package storage

import (
	"database/sql"
	"slices"
	"time"

	"mogate/internal/model"
)

func migrateProtectionV5(tx *sql.Tx) error {
	if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS presets (id TEXT PRIMARY KEY, data TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS virtual_patches (id TEXT PRIMARY KEY, data TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS api_schemas (id TEXT PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE, data TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS cert_alerts (site_id TEXT PRIMARY KEY, sent INTEGER NOT NULL);
 CREATE TRIGGER IF NOT EXISTS cleanup_site_protection AFTER DELETE ON sites BEGIN
 DELETE FROM api_schemas WHERE id=old.id;
 UPDATE presets SET data=json_set(data,'$.enabled',json('false'),'$.site_id','') WHERE json_extract(data,'$.site_id')=old.id;
 END;`); err != nil {
		return err
	}
	for _, v := range model.DefaultPresets() {
		if err := put(tx, "presets", v.ID, v); err != nil {
			return err
		}
	}
	for _, v := range model.DefaultPatches() {
		if err := put(tx, "virtual_patches", v.ID, v); err != nil {
			return err
		}
	}
	return nil
}

// Older databases only seeded the preset catalog at schema creation.
// Merge missing built-ins as disabled without changing persisted scopes.
func (s *Store) Presets() ([]model.Preset, error) {
	items, err := list[model.Preset](s, "presets")
	if err != nil {
		return nil, err
	}
	for _, def := range model.DefaultPresets() {
		i := slices.IndexFunc(items, func(v model.Preset) bool { return v.ID == def.ID })
		if i < 0 {
			items = append(items, def)
		} else if def.ID == model.DiscoursePreset {
			// Discourse paths are display hints, never rule exclusions.
			// Refresh old catalogs without changing the stored binding.
			items[i].Description, items[i].Paths = def.Description, def.Paths
		}
	}
	return items, nil
}
func (s *Store) SavePreset(v model.Preset) error { return put(s.db, "presets", v.ID, v) }
func (s *Store) Patches() ([]model.VirtualPatch, error) {
	return list[model.VirtualPatch](s, "virtual_patches")
}
func (s *Store) SavePatch(v model.VirtualPatch) error {
	v.Hits24h = 0
	return put(s.db, "virtual_patches", v.ID, v)
}
func (s *Store) DeletePatch(id string) error         { return s.remove("virtual_patches", id) }
func (s *Store) Schemas() ([]model.APISchema, error) { return list[model.APISchema](s, "api_schemas") }
func (s *Store) SaveSchema(v model.APISchema) error  { return put(s.db, "api_schemas", v.SiteID, v) }
func (s *Store) PatchHits() (map[string]int64, error) {
	rows, err := s.db.Query(`SELECT rule_id,SUM(repeat_count) FROM attack_events WHERE engine='coraza' AND timestamp>=? GROUP BY rule_id`, time.Now().Add(-24*time.Hour).UnixNano())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var id string
		var n int64
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// Claim before sending, so restarts and reloads cannot repeat a notification.
func (s *Store) ClaimCertAlert(id string, now time.Time) (bool, error) {
	res, err := s.db.Exec(`INSERT INTO cert_alerts(site_id,sent) VALUES(?,?) ON CONFLICT(site_id) DO UPDATE SET sent=excluded.sent WHERE sent<=?`, id, now.Unix(), now.Add(-24*time.Hour).Unix())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// Closing signals background readers to stop when the store shuts down.
func (s *Store) Closing() <-chan struct{} { return s.stop }
