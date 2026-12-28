package storage

import (
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"mogate/internal/model"
)

const policyRevisionSQL = "SELECT policy_revision FROM fleet_state WHERE id='hub'"

func (s *Store) PolicyRevision() (int64, error) {
	var revision int64
	err := s.db.QueryRow(policyRevisionSQL).Scan(&revision)
	return revision, err
}

func (s *Store) BumpPolicyRevision() (int64, error) {
	var revision int64
	err := s.db.QueryRow(`UPDATE fleet_state SET policy_revision=policy_revision+1,updated_at=?
 WHERE id='hub' RETURNING policy_revision`, time.Now().UnixNano()).Scan(&revision)
	return revision, err
}

func (s *Store) FleetJoinDefaults() (model.FleetJoinDefaults, error) {
	var defaults model.FleetJoinDefaults
	err := s.get("system_settings", "fleet_join_defaults", &defaults)
	if errors.Is(err, sql.ErrNoRows) {
		return defaults, nil
	}
	return defaults, err
}

func (s *Store) CreateFleetJoinToken(tok model.FleetJoinToken) error {
	return s.CreateFleetJoinTokenWithDefaults(tok, nil)
}

// A nil defaults argument preserves the previous settings for legacy clients.
func (s *Store) CreateFleetJoinTokenWithDefaults(tok model.FleetJoinToken, defaults *model.FleetJoinDefaults) error {
	if tok.ID == "" || tok.TokenHash == "" || tok.ExpiresAt.IsZero() || tok.UsedAt != nil || tok.UsedByNode != "" {
		return errors.New("invalid fleet join token")
	}
	if tok.CreatedAt.IsZero() {
		tok.CreatedAt = time.Now()
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`INSERT INTO fleet_join_tokens
 (id,token_hash,name_hint,group_name,created_by,expires_at,created_at) VALUES(?,?,?,?,?,?,?)`,
		tok.ID, tok.TokenHash, tok.NameHint, tok.Group, tok.CreatedBy, tok.ExpiresAt.UnixNano(), tok.CreatedAt.UnixNano())
	if err != nil {
		return err
	}
	if defaults != nil {
		if err := put(tx, "system_settings", "fleet_join_defaults", defaults); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func optionalFleetTime(ns sql.NullInt64) *time.Time {
	if !ns.Valid {
		return nil
	}
	t := time.Unix(0, ns.Int64).UTC()
	return &t
}

// FleetJoinTokens includes all usable tokens plus the most recent 100
// registrations or expirations. Credentials never enter the result set.
func (s *Store) FleetJoinTokens() ([]model.FleetJoinToken, error) {
	return queryRows(s, `SELECT id,name_hint,group_name,created_by,expires_at,used_at,used_by_node,created_at
 FROM fleet_join_tokens WHERE (used_at IS NULL AND expires_at>?1) OR id IN (
    SELECT id FROM fleet_join_tokens WHERE used_at IS NOT NULL OR expires_at<=?1
    ORDER BY coalesce(used_at,expires_at) DESC,rowid DESC LIMIT 100)
 ORDER BY created_at DESC,rowid DESC`, func(rows *sql.Rows, tok *model.FleetJoinToken) error {
		var created, expires int64
		var used sql.NullInt64
		if err := rows.Scan(&tok.ID, &tok.NameHint, &tok.Group, &tok.CreatedBy, &expires, &used, &tok.UsedByNode, &created); err != nil {
			return err
		}
		tok.CreatedAt, tok.ExpiresAt = time.Unix(0, created).UTC(), time.Unix(0, expires).UTC()
		tok.UsedAt = optionalFleetTime(used)
		return nil
	}, time.Now().UnixNano())
}

func (s *Store) DeleteFleetJoinToken(id string) error { return s.remove("fleet_join_tokens", id) }

// ConsumeFleetJoinToken claims the token with a conditional write. Registration
// failures roll back that claim, and competing claims cannot both succeed.
func (s *Store) ConsumeFleetJoinToken(tokenHash string, now time.Time, node model.FleetNode) (int64, error) {
	if node.ID == "" || node.ID == "local" || node.ID == "*" || node.TokenHash == "" {
		return 0, errors.New("invalid fleet node ID or missing node token hash")
	}
	if node.CreatedAt.IsZero() {
		node.CreatedAt = now
	}
	if node.Status == "" {
		node.Status = "online"
		if node.LastSeenAt == nil {
			node.LastSeenAt = &now
		}
	}
	var seen *int64
	if node.LastSeenAt != nil {
		seen = new(node.LastSeenAt.UnixNano())
	}
	stats, err := json.Marshal(node.DLPStats)
	if err != nil {
		return 0, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if err = changed(tx.Exec(`UPDATE fleet_join_tokens SET used_at=?,used_by_node=?
 WHERE token_hash=? AND used_at IS NULL AND expires_at>?`, now.UnixNano(), node.ID, tokenHash, now.UnixNano())); err != nil {
		return 0, err
	}
	_, err = tx.Exec(`INSERT INTO fleet_nodes
 (id,name,group_name,token_hash,status,version,engine_version,ip,os_arch,applied_revision,sync_requested,
 cpu_percent,memory_rss_mb,qps,blocked_ps,active_sites,dlp_stats,last_error,last_seen_at,created_at)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		node.ID, node.Name, node.Group, node.TokenHash, node.Status, node.Version, node.EngineVersion, node.IP, node.OSArch,
		node.AppliedRevision, node.SyncRequested, node.CPUPercent, node.MemoryRSSMB, node.QPS, node.BlockedPS,
		node.ActiveSites, string(stats), node.LastError, seen, node.CreatedAt.UnixNano())
	if err != nil {
		return 0, err
	}
	var revision int64
	if err = tx.QueryRow(policyRevisionSQL).Scan(&revision); err != nil {
		return 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	return revision, nil
}

const fleetNodeColumns = `id,name,group_name,status,version,engine_version,ip,os_arch,
 applied_revision,(` + policyRevisionSQL + `),sync_requested,cpu_percent,memory_rss_mb,qps,blocked_ps,
 active_sites,dlp_stats,last_error,last_seen_at,created_at`

func scanFleetNode(row scanner, n *model.FleetNode, hash *string) error {
	var stats []byte
	var seen sql.NullInt64
	var created int64
	fields := []any{&n.ID, &n.Name, &n.Group, &n.Status, &n.Version, &n.EngineVersion, &n.IP, &n.OSArch,
		&n.AppliedRevision, &n.DesiredRevision, &n.SyncRequested, &n.CPUPercent, &n.MemoryRSSMB, &n.QPS, &n.BlockedPS,
		&n.ActiveSites, &stats, &n.LastError, &seen, &created}
	if hash != nil {
		fields = append(fields, hash)
	}
	if err := row.Scan(fields...); err != nil {
		return err
	}
	n.LastSeenAt = optionalFleetTime(seen)
	n.CreatedAt = time.Unix(0, created).UTC()
	return json.Unmarshal(stats, &n.DLPStats)
}

func (s *Store) FleetNodes() ([]model.FleetNode, error) {
	return queryRows(s, "SELECT "+fleetNodeColumns+" FROM fleet_nodes ORDER BY created_at DESC,id", func(rows *sql.Rows, n *model.FleetNode) error {
		return scanFleetNode(rows, n, nil)
	})
}

func (s *Store) FleetNode(id string) (model.FleetNode, error) {
	var n model.FleetNode
	err := scanFleetNode(s.db.QueryRow("SELECT "+fleetNodeColumns+" FROM fleet_nodes WHERE id=?", id), &n, nil)
	return n, err
}

func (s *Store) AuthenticateFleetNode(id, tokenHash string) (model.FleetNode, error) {
	var n model.FleetNode
	var stored string
	row := s.db.QueryRow("SELECT "+fleetNodeColumns+",token_hash FROM fleet_nodes WHERE id=?", id)
	if err := scanFleetNode(row, &n, &stored); err != nil {
		return model.FleetNode{}, err
	}
	if stored == "" || subtle.ConstantTimeCompare([]byte(stored), []byte(tokenHash)) != 1 {
		return model.FleetNode{}, ErrNotFound
	}
	return n, nil
}

func (s *Store) UpdateFleetNodeMeta(id, name, group string) (model.FleetNode, error) {
	var n model.FleetNode
	row := s.db.QueryRow("UPDATE fleet_nodes SET name=?,group_name=? WHERE id=? RETURNING "+fleetNodeColumns, name, group, id)
	err := scanFleetNode(row, &n, nil)
	return n, err
}

func (s *Store) UpdateFleetNodeHeartbeat(id, ip string, hb model.FleetHeartbeatRequest, now time.Time) (model.FleetNode, error) {
	var n model.FleetNode
	stats, err := json.Marshal(hb.DLPStats)
	if err != nil {
		return n, err
	}
	status := "online"
	if hb.LastError != "" {
		status = "error"
	}
	row := s.db.QueryRow(`UPDATE fleet_nodes SET ip=?,version=?,engine_version=?,os_arch=?,applied_revision=?,
 cpu_percent=?,memory_rss_mb=?,qps=?,blocked_ps=?,active_sites=?,dlp_stats=?,last_error=?,status=?,last_seen_at=?,
 sync_requested=CASE WHEN ?>=(`+policyRevisionSQL+`) THEN 0 ELSE sync_requested END
 WHERE id=? RETURNING `+fleetNodeColumns,
		ip, hb.Version, hb.EngineVersion, hb.OSArch, hb.AppliedRevision, hb.CPUPercent, hb.MemoryRSSMB,
		hb.QPS, hb.BlockedPS, hb.ActiveSites, string(stats), hb.LastError, status, now.UnixNano(), hb.AppliedRevision, id)
	err = scanFleetNode(row, &n, nil)
	return n, err
}

func (s *Store) RequestFleetNodeSync(id string) error {
	return changed(s.db.Exec("UPDATE fleet_nodes SET sync_requested=1 WHERE id=?", id))
}

func (s *Store) DeleteFleetNode(id string) error { return s.remove("fleet_nodes", id) }

// SaveFleetAgentConfig atomically replaces the credential file with a private
// file even if an earlier copy had overly permissive access bits.
func (s *Store) SaveFleetAgentConfig(cfg model.FleetAgentConfig) error {
	f, err := os.CreateTemp(s.DataDir(), ".fleet-agent-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = json.NewEncoder(f).Encode(cfg); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(s.DataDir(), "fleet-agent.json"))
}

func (s *Store) LoadFleetAgentConfig() (model.FleetAgentConfig, error) {
	var cfg model.FleetAgentConfig
	data, err := os.ReadFile(filepath.Join(s.DataDir(), "fleet-agent.json"))
	if err != nil {
		return cfg, err
	}
	err = json.Unmarshal(data, &cfg)
	return cfg, err
}
