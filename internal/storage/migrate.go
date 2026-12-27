package storage

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"

	"mogate/internal/model"
)

// Version 1 stores one JSON document per site. Keep it as the only source
// of truth, with SQL columns projected from the same document. This avoids
// split writes and preserves fields unknown to the current binary.
func migrateV2(tx *sql.Tx) error {
	room, err := json.Marshal(model.DefaultWaitingRoom())
	if err != nil {
		return err
	}
	protection, err := json.Marshal(model.DefaultDynamicEncrypt())
	if err != nil {
		return err
	}
	if _, err = tx.Exec(`UPDATE sites SET data=json_insert(data,
 '$.auto_tls',json('false'),'$.cert_status','none','$.cert_issuer','','$.cert_expires_at','',
 '$.waiting_room',json(?),'$.dynamic_encrypt',json(?))`, string(room), string(protection)); err != nil {
		return err
	}
	_, err = tx.Exec(`
 UPDATE system_settings SET data=json_insert(data,
 '$.auto_tls_open',json('false'),'$.acme_staging',json('true'),'$.acme_email','',
 '$.acme_http_port',80,'$.alert_on_attack',json('false'),'$.alert_min_interval_sec',60)
 WHERE id='settings';
 ALTER TABLE sites ADD COLUMN auto_tls INTEGER AS (json_extract(data,'$.auto_tls'));
 ALTER TABLE sites ADD COLUMN cert_status TEXT AS (json_extract(data,'$.cert_status'));
 ALTER TABLE sites ADD COLUMN cert_issuer TEXT AS (json_extract(data,'$.cert_issuer'));
 ALTER TABLE sites ADD COLUMN cert_expires_at TEXT AS (json_extract(data,'$.cert_expires_at'));
 ALTER TABLE sites ADD COLUMN waiting_room TEXT AS (json_extract(data,'$.waiting_room'));
 ALTER TABLE sites ADD COLUMN dynamic_encrypt TEXT AS (json_extract(data,'$.dynamic_encrypt'));
 PRAGMA user_version=2;`)
	return err
}

// Keep JSON as the source of truth, projecting the scope for SQL consumers.
// json_insert preserves any existing fields, including unknown site extensions.
func migrateV3(tx *sql.Tx) error {
	var site model.Site
	model.NormalizeSite(&site)
	var settings model.Settings
	model.NormalizeSettings(&settings)
	encode := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	if _, err := tx.Exec(`UPDATE sites SET data=json_insert(data,
 '$.upstreams',CASE WHEN coalesce(json_extract(data,'$.upstream'),'')='' THEN json('[]')
 ELSE json_array(json_object('url',json_extract(data,'$.upstream'),'weight',1,'healthy',json('true'),'latency_ms',0,'last_error','')) END,
 '$.lb_strategy',?,'$.health_check',json(?),'$.crs_override',json(?),
 '$.geo',json(?),'$.bot_challenge',json(?),'$.dlp',json(?))`,
		site.LBStrategy, encode(site.HealthCheck), encode(site.CRSOverride), encode(site.Geo), encode(site.BotChallenge), encode(site.DLP)); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE system_settings SET data=json_insert(data,
 '$.real_ip_mode',?,'$.real_ip_header',?,'$.trusted_proxies',json(?)) WHERE id='settings'`,
		settings.RealIPMode, settings.RealIPHeader, encode(settings.TrustedProxies)); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO engine_configs(id,data) VALUES('geo',?) ON CONFLICT DO NOTHING`, encode(site.Geo)); err != nil {
		return err
	}
	_, err := tx.Exec(`
 UPDATE ip_rules SET data=json_insert(data,'$.site_id','');
 ALTER TABLE ip_rules ADD COLUMN site_id TEXT AS (coalesce(json_extract(data,'$.site_id'),'')) VIRTUAL;
 CREATE INDEX ip_rules_site ON ip_rules(site_id);
 CREATE TABLE audit_logs (
 id TEXT PRIMARY KEY,timestamp INTEGER NOT NULL,username TEXT NOT NULL,client_ip TEXT NOT NULL,
 action TEXT NOT NULL,target TEXT NOT NULL,detail TEXT NOT NULL,status TEXT NOT NULL);
 CREATE INDEX audit_time ON audit_logs(timestamp DESC);
 CREATE INDEX audit_action_time ON audit_logs(action,timestamp DESC);
 PRAGMA user_version=3;`)
	return err
}

// As in v2, expose a generated JSON column and keep site writes atomic.
func migrateV4(tx *sql.Tx) error {
	defaults, err := json.Marshal(model.DefaultMaintenance())
	if err != nil {
		return err
	}
	if _, err = tx.Exec(`UPDATE sites SET data=json_insert(data,'$.maintenance',json(?),'$.mode','protect')`, string(defaults)); err != nil {
		return err
	}
	_, err = tx.Exec(`
 ALTER TABLE sites ADD COLUMN maintenance TEXT AS (json_extract(data,'$.maintenance')) VIRTUAL;
 PRAGMA user_version=4;`)
	return err
}

func migrateV5(tx *sql.Tx) error {
	if _, err := tx.Exec(`
 ALTER TABLE attack_events ADD COLUMN repeat_count INTEGER NOT NULL DEFAULT 1;
 ALTER TABLE attack_events ADD COLUMN ja3_hash TEXT NOT NULL DEFAULT '';
 ALTER TABLE attack_events ADD COLUMN ja4 TEXT NOT NULL DEFAULT '';
 ALTER TABLE attack_events ADD COLUMN bot_fingerprint TEXT NOT NULL DEFAULT '';
 ALTER TABLE users ADD COLUMN totp_secret TEXT NOT NULL DEFAULT '';
 ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0;
 UPDATE system_settings SET data=json_insert(data,
 '$.admin_allow_ips',json('[]'),'$.max_conns_per_ip',128,'$.slow_header_timeout_sec',10,
 '$.cert_expiry_alert_days',14,'$.event_aggregate_window_sec',10) WHERE id='settings';
 PRAGMA user_version=5;`); err != nil {
		return err
	}
	return migrateProtectionV5(tx)
}

func migrateV6(tx *sql.Tx) error {
	_, err := tx.Exec(`
 ALTER TABLE users ADD COLUMN created_at TEXT NOT NULL DEFAULT '';
 UPDATE users SET created_at=strftime('%Y-%m-%dT%H:%M:%SZ','now');
 CREATE TABLE ip_feeds (
 id TEXT PRIMARY KEY,name TEXT NOT NULL,url TEXT NOT NULL,enabled INTEGER NOT NULL,
 interval_hours INTEGER NOT NULL,entry_count INTEGER NOT NULL DEFAULT 0,
 last_sync TEXT NOT NULL DEFAULT '',last_error TEXT NOT NULL DEFAULT '',entries TEXT NOT NULL DEFAULT '[]');
 PRAGMA user_version=6;`)
	return err
}

func migrateV7(tx *sql.Tx) error {
	_, err := tx.Exec(`
 ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0;
 PRAGMA user_version=7;`)
	return err
}

// Let SQLite recover and checkpoint any pending WAL before moving the main
// file. Never replace a newer database, even if another process just created it.
func migrateDatabaseFile(dir, path string) error {
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	legacy := filepath.Join(dir, "aegis.db")
	if _, err := os.Stat(legacy); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	dsn := url.URL{Scheme: "file", Path: filepath.ToSlash(legacy), RawQuery: "mode=rw"}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return err
	}
	// Switching out of WAL requires an exclusive lock and flushes committed
	// pages. Refuse to migrate while the previous service is still running.
	var mode string
	err = db.QueryRow("PRAGMA journal_mode=DELETE").Scan(&mode)
	if err = errors.Join(err, db.Close()); err != nil {
		return err
	}
	if mode != "delete" {
		return errors.New("stop the previous service before migrating SQLite")
	}
	if err := os.Link(legacy, path); err != nil {
		return err
	}
	return os.Remove(legacy)
}

func migrateV8(tx *sql.Tx, dataDir string) error {
	// Replace only shipped defaults. Custom page text and log paths belong to the operator.
	_, err := tx.Exec(`
 CREATE TABLE emergency_state (id TEXT PRIMARY KEY, data TEXT NOT NULL);
 UPDATE system_settings SET data=json_set(data,'$.block_page_title','访问已被 墨关 MoGate 拦截')
 WHERE id='settings' AND json_extract(data,'$.block_page_title')='访问已被 AegisWAF 拦截';
 UPDATE sites SET data=json_set(data,'$.waiting_room.custom_subtitle',?)
 WHERE json_extract(data,'$.waiting_room.custom_subtitle')='AegisWAF 智能等候室保护中，请勿关闭页面';
 PRAGMA user_version=8;`, model.DefaultWaitingRoom().CustomSubtitle)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE engine_configs SET data=json_set(data,'$.log_file_path',?)
 WHERE id='crowdsec' AND json_extract(data,'$.log_file_path')=?`,
		filepath.Join(dataDir, "crowdsec-mogate.jsonl"), filepath.Join(dataDir, "crowdsec-waf.jsonl"))
	return err
}

func migrateV9(tx *sql.Tx) error {
	data, err := json.Marshal(model.DefaultSemanticConfig())
	if err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT OR IGNORE INTO engine_configs(id,data) VALUES('semantic',?)", string(data)); err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE sites SET data=json_set(data,'$.engines.semantic',json('true'))
 WHERE json_extract(data,'$.engines.semantic') IS NULL;
 PRAGMA user_version=9;`)
	return err
}

// Fleet timestamps use Unix nanoseconds, matching attack_events. The desired
// revision is read from fleet_state so a policy bump needs only one write.
func migrateV10(tx *sql.Tx) error {
	_, err := tx.Exec(`
 CREATE TABLE fleet_nodes (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, group_name TEXT NOT NULL,
    token_hash TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('online','offline','error')),
    version TEXT NOT NULL, engine_version TEXT NOT NULL, ip TEXT NOT NULL, os_arch TEXT NOT NULL,
    applied_revision INTEGER NOT NULL DEFAULT 0, sync_requested INTEGER NOT NULL DEFAULT 0,
    cpu_percent REAL NOT NULL DEFAULT 0, memory_rss_mb REAL NOT NULL DEFAULT 0,
    qps REAL NOT NULL DEFAULT 0, blocked_ps REAL NOT NULL DEFAULT 0,
    active_sites INTEGER NOT NULL DEFAULT 0, dlp_stats TEXT NOT NULL DEFAULT '{}',
    last_error TEXT NOT NULL DEFAULT '', last_seen_at INTEGER, created_at INTEGER NOT NULL
 );
 CREATE TABLE fleet_join_tokens (
    id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, name_hint TEXT NOT NULL,
    group_name TEXT NOT NULL, created_by TEXT NOT NULL, expires_at INTEGER NOT NULL,
    used_at INTEGER, used_by_node TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL
 );
 CREATE TABLE fleet_state (
    id TEXT PRIMARY KEY, policy_revision INTEGER NOT NULL DEFAULT 1, updated_at INTEGER NOT NULL DEFAULT 0
 );
 INSERT OR IGNORE INTO fleet_state(id,policy_revision,updated_at) VALUES('hub',1,0);
 ALTER TABLE attack_events ADD COLUMN node_id TEXT NOT NULL DEFAULT '';
 ALTER TABLE attack_events ADD COLUMN node_name TEXT NOT NULL DEFAULT '';
 CREATE INDEX idx_events_node_time ON attack_events(node_id,timestamp DESC);
 PRAGMA user_version=10;`)
	return err
}

func migrateV11(tx *sql.Tx) error {
	_, err := tx.Exec(`
 CREATE TABLE IF NOT EXISTS revoked_sessions (
    sid TEXT PRIMARY KEY, expires_at INTEGER NOT NULL
 );
 CREATE INDEX IF NOT EXISTS idx_revoked_sessions_exp ON revoked_sessions(expires_at);
 PRAGMA user_version=11;`)
	return err
}
