package storage

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestLegacyRoomChallenge(t *testing.T) {
	s := openStore(t, t.TempDir())
	for _, enabled := range []bool{false, true} {
		site := model.Site{ID: "legacy", WaitingRoom: model.DefaultWaitingRoom()}
		site.WaitingRoom.Enabled = true
		site.WaitingRoom.RequireChallenge = nil
		site.BotChallenge.Enabled = enabled
		check(t, put(s.db, "sites", site.ID, site))
		got, err := s.Site(site.ID)
		check(t, err)
		got.BotChallenge.Enabled = !enabled
		check(t, s.SaveSite(got))
		got, err = s.Site(site.ID)
		check(t, err)
		if required := got.WaitingRoom.RequireChallenge; required == nil || *required != enabled {
			t.Fatal("legacy admission setting changed with site switch", enabled)
		}
	}
}

func TestUpgradeVersionOne(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, "mogate.db"))
	check(t, err)
	_, err = db.Exec(schema)
	check(t, err)
	_, err = db.Exec(`
 INSERT INTO sites VALUES ('old','{"id":"old","name":"original","domains":["old.example"],"listen_port":8088,"enabled":true}');
 INSERT INTO system_settings VALUES ('settings','{"block_page_title":"keep","alert_webhook_type":"generic","log_retention_days":12}');
 INSERT INTO system_settings VALUES ('jwt_secret','not-json-secret');
 INSERT INTO users VALUES ('owner','old-hash','admin');`)
	check(t, err)
	check(t, db.Close())
	s := openStore(t, dir)
	if s.FirstRun {
		t.Fatal("reseeded version 1 database")
	}
	secret, err := s.JWTSecret()
	check(t, err)
	user, err := s.User("owner")
	check(t, err)
	settings, err := s.Settings()
	check(t, err)
	if user.PasswordHash != "old-hash" || secret != "not-json-secret" || settings.PageTheme != "safeline" || settings.BlockPageTitle != "keep" || settings.LogRetentionDays != 12 ||
		settings.AutoTLSOpen || !settings.ACMEStaging || settings.ACMEHTTPPort != 80 || settings.AlertOnAttack || settings.AlertMinIntervalSec != 60 {
		t.Fatalf("lost settings: %+v", settings)
	}
	site, err := s.Site("old")
	check(t, err)
	if site.Name != "original" || site.ListenPort != 8088 || site.AutoTLS || site.CertStatus != "none" || !reflect.DeepEqual(site.WaitingRoom, model.DefaultWaitingRoom()) || !reflect.DeepEqual(site.DynamicEncrypt, model.DefaultDynamicEncrypt()) {
		t.Fatal(site)
	}
	settings.PageTheme = "linear"
	settings.AutoTLSOpen = true
	settings.ACMEStaging = false
	settings.ACMEEmail = "admin@example.org"
	settings.AlertOnAttack = true
	check(t, s.SaveSettings(settings))
	site.AutoTLS = true
	site.DynamicEncrypt.EncryptHTML = false
	site.DynamicEncrypt.ExcludePaths = []string{}
	site.WaitingRoom.MaxConcurrent = 37
	site.CertStatus = "active"
	site.CertIssuer = "test"
	site.CertExpiresAt = "2028-01-01T00:00:00Z"
	check(t, s.SaveSite(site))
	check(t, s.Close())
	s = openStore(t, dir)
	v, err := s.Settings()
	check(t, err)
	saved, err := s.Site("old")
	check(t, err)
	if !reflect.DeepEqual(v, settings) || !reflect.DeepEqual(saved, site) {
		t.Fatalf("roundtrip: %+v %+v", v, saved)
	}
	var version int
	check(t, s.db.QueryRow("PRAGMA user_version").Scan(&version))
	var wr, de string
	check(t, s.db.QueryRow("SELECT waiting_room,dynamic_encrypt FROM sites WHERE auto_tls=1 AND cert_status='active' AND cert_issuer='test' AND cert_expires_at<>''").Scan(&wr, &de))
	if version != schemaVersion || !json.Valid([]byte(wr)) || !json.Valid([]byte(de)) {
		t.Fatal(version, wr, de)
	}
}

func TestUpgradeVersionTwo(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, "mogate.db"))
	check(t, err)
	_, err = db.Exec(schema)
	check(t, err)
	tx, err := db.Begin()
	check(t, err)
	check(t, migrateV2(tx))
	_, err = tx.Exec(`
 INSERT INTO sites(id,data) VALUES ('legacy','{"id":"legacy","upstream":"http://example.org","extra":"keep","waiting_room":{"enabled":true,"max_concurrent":42}}');
 INSERT INTO ip_rules(id,data) VALUES ('deny','{"id":"deny","list_type":"blacklist","ip_cidr":"8.8.8.8"}');
 INSERT INTO system_settings VALUES ('settings','{"page_theme":"","log_retention_days":12,"acme_email":"test@example.org"}');
 INSERT INTO system_settings VALUES ('jwt_secret','old-secret');
 INSERT INTO metric_buckets VALUES (123,'legacy',80,5,22);`)
	check(t, err)
	check(t, tx.Commit())
	check(t, db.Close())
	s := openStore(t, dir)
	var version, requests int
	var extra, scope, url string
	check(t, s.db.QueryRow("PRAGMA user_version").Scan(&version))
	check(t, s.db.QueryRow("SELECT json_extract(data,'$.extra'),json_extract(data,'$.upstreams[0].url') FROM sites").Scan(&extra, &url))
	check(t, s.db.QueryRow("SELECT requests FROM metric_buckets").Scan(&requests))
	check(t, s.db.QueryRow("SELECT site_id FROM ip_rules WHERE id='deny'").Scan(&scope))
	site, err := s.Site("legacy")
	check(t, err)
	settings, err := s.Settings()
	check(t, err)
	secret, err := s.JWTSecret()
	check(t, err)
	if version != schemaVersion || s.FirstRun || extra != "keep" || url != "http://example.org" || requests != 80 || scope != "" || site.WaitingRoom.MaxConcurrent != 42 || site.BotChallenge.Difficulty != 16 || !reflect.DeepEqual(site.DLP, model.DefaultDLP()) || settings.PageTheme != "safeline" || settings.RealIPMode != "direct" || len(settings.TrustedProxies) != 2 || settings.LogRetentionDays != 12 || secret != "old-secret" {
		t.Fatal(site, settings, version, requests, scope, extra, url)
	}
	check(t, s.SaveIPRule(model.IPRule{ID: "deny", SiteID: "legacy", IPCIDR: "8.8.8.8", ListType: "blacklist"}))
	check(t, s.db.QueryRow("SELECT site_id FROM ip_rules").Scan(&scope))
	if scope != "legacy" {
		t.Fatal(scope)
	}
	check(t, s.Close())
	s = openStore(t, dir)
	var n int
	check(t, s.db.QueryRow("SELECT count(*) FROM audit_logs").Scan(&n))
}

func TestUpgradeVersionThree(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, "mogate.db"))
	check(t, err)
	_, err = db.Exec(schema)
	check(t, err)
	tx, err := db.Begin()
	check(t, err)
	check(t, migrateV2(tx))
	check(t, migrateV3(tx))
	_, err = tx.Exec(`
 INSERT INTO sites(id,data) VALUES
 ('legacy','{"id":"legacy","mode":"observe","name":"before","extra":{"keep":true}}'),
 ('custom','{"id":"custom","mode":"protect","maintenance":{"title":"保留","allow_ips":[]}}');
 INSERT INTO audit_logs VALUES ('a',1,'admin','127.0.0.1','login','','','success');`)
	check(t, err)
	check(t, tx.Commit())
	check(t, db.Close())

	s := openStore(t, dir)
	var version, extra, logs int
	var column string
	check(t, s.db.QueryRow("PRAGMA user_version").Scan(&version))
	check(t, s.db.QueryRow("SELECT maintenance,json_extract(data,'$.extra.keep') FROM sites WHERE id='legacy'").Scan(&column, &extra))
	check(t, s.db.QueryRow("SELECT count(*) FROM audit_logs").Scan(&logs))
	var config model.MaintenanceConfig
	check(t, json.Unmarshal([]byte(column), &config))
	site, err := s.Site("legacy")
	check(t, err)
	if s.FirstRun || version != schemaVersion || logs != 1 || extra != 1 || site.Mode != "observe" || site.Name != "before" ||
		!reflect.DeepEqual(config, model.DefaultMaintenance()) || !reflect.DeepEqual(site.Maintenance, config) {
		t.Fatal(version, logs, extra, site, config)
	}
	custom, err := s.Site("custom")
	check(t, err)
	if custom.Maintenance.Title != "保留" || custom.Maintenance.AllowIPs == nil || len(custom.Maintenance.AllowIPs) != 0 {
		t.Fatal(custom.Maintenance)
	}
	custom.Mode = "maintenance"
	custom.Maintenance.EstimatedTime = "明天"
	check(t, s.SaveSite(custom))
	check(t, s.Close())
	s = openStore(t, dir)
	saved, err := s.Site("custom")
	check(t, err)
	if saved.Mode != "maintenance" || !reflect.DeepEqual(saved.Maintenance, custom.Maintenance) {
		t.Fatal(saved)
	}
	check(t, s.db.QueryRow("SELECT json_extract(maintenance,'$.estimated_time') FROM sites WHERE id='custom'").Scan(&column))
	if column != "明天" {
		t.Fatal(column)
	}
	saved.Mode = "invalid"
	if err := s.SaveSite(saved); err == nil {
		t.Fatal("accepted invalid mode")
	}
}

func TestUpgradeVersionFour(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, "mogate.db"))
	check(t, err)
	_, err = db.Exec(schema)
	check(t, err)
	tx, err := db.Begin()
	check(t, err)
	check(t, migrateV2(tx))
	check(t, migrateV3(tx))
	check(t, migrateV4(tx))
	_, err = tx.Exec(`
 INSERT INTO users VALUES('admin','hash-v4','admin');
 INSERT INTO system_settings VALUES('jwt_secret','legacy-secret'),('settings','{"log_retention_days":17,"other":"keep"}');
 INSERT INTO sites(id,data) VALUES('old','{"id":"old","name":"legacy","mode":"protect"}');
 INSERT INTO attack_events VALUES('old-hit',123,'old','legacy','192.0.2.1','CN','GET','test','/','coraza','SQLi','942100','message',0,'blocked',403,2.5,'browser','sample','{"key":"value"}','body','raw');
 INSERT INTO metric_buckets VALUES(1,'old',14,7,99);
 INSERT INTO audit_logs VALUES('event',1,'admin','127.0.0.1','auth.login','','','success');`)
	check(t, err)
	check(t, tx.Commit())
	check(t, db.Close())
	s := openStore(t, dir)
	var version, blocked, logs int
	var other string
	check(t, s.db.QueryRow("PRAGMA user_version").Scan(&version))
	check(t, s.db.QueryRow("SELECT blocked FROM metric_buckets").Scan(&blocked))
	check(t, s.db.QueryRow("SELECT COUNT(*) FROM audit_logs").Scan(&logs))
	check(t, s.db.QueryRow("SELECT json_extract(data,'$.other') FROM system_settings WHERE id='settings'").Scan(&other))
	event, err := s.Event("old-hit")
	check(t, err)
	cfg, err := s.Settings()
	check(t, err)
	u, err := s.User("admin")
	check(t, err)
	secret, err := s.JWTSecret()
	check(t, err)
	site, err := s.Site("old")
	check(t, err)
	if version != schemaVersion || blocked != 7 || logs != 1 || other != "keep" || site.Name != "legacy" || u.PasswordHash != "hash-v4" || u.TOTPEnabled || u.TOTPSecret != "" || secret != "legacy-secret" {
		t.Fatal("v4 identity or policy loss")
	}
	if event.RepeatCount != 1 || event.JA3Hash != "" || event.JA4 != "" || event.BotFingerprint != "" || event.RawRequest != "raw" || event.Headers["key"] != "value" || event.LatencyMS != 2.5 {
		t.Fatal(event)
	}
	if cfg.LogRetentionDays != 17 || cfg.MaxConnsPerIP != 128 || cfg.SlowHeaderTimeoutSec != 10 || cfg.CertExpiryAlertDays != 14 || cfg.EventAggregateWindowSec != 10 || cfg.AdminAllowIPs == nil {
		t.Fatal(cfg)
	}
}

func TestUpgradeVersionFive(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, "mogate.db"))
	check(t, err)
	tx, err := db.Begin()
	check(t, err)
	_, err = tx.Exec(schema)
	check(t, err)
	for _, step := range []func(*sql.Tx) error{migrateV2, migrateV3, migrateV4, migrateV5} {
		check(t, step(tx))
	}
	_, err = tx.Exec(`INSERT INTO users VALUES('admin','hash-v5','admin','secret',1);
 INSERT INTO sites(id,data) VALUES('example','{"id":"example","mode":"observe","opaque":23}');
 INSERT INTO system_settings VALUES('settings','{"page_theme":"linear"}');
 INSERT INTO metric_buckets VALUES(42,'example',99,9,111);`)
	check(t, err)
	check(t, tx.Commit())
	check(t, db.Close())
	s := openStore(t, dir)
	var version, extra, requests, n int
	var created string
	check(t, s.db.QueryRow("PRAGMA user_version").Scan(&version))
	check(t, s.db.QueryRow("SELECT created_at FROM users").Scan(&created))
	check(t, s.db.QueryRow("SELECT json_extract(data,'$.opaque') FROM sites").Scan(&extra))
	check(t, s.db.QueryRow("SELECT requests FROM metric_buckets").Scan(&requests))
	check(t, s.db.QueryRow("SELECT count(*) FROM ip_feeds").Scan(&n))
	u, err := s.User("admin")
	check(t, err)
	cfg, err := s.Settings()
	check(t, err)
	if version != schemaVersion || created == "" || extra != 23 || requests != 99 || n != 0 || u.PasswordHash != "hash-v5" || u.Role != "admin" || !u.TOTPEnabled || u.TOTPSecret != "secret" || cfg.PageTheme != "linear" || cfg.Cluster.Enabled || cfg.DigestHour != 9 {
		t.Fatal(version, created, extra, requests, n, u.Role, cfg)
	}
}

func TestUpgradeVersionSix(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, "mogate.db"))
	check(t, err)
	tx, err := db.Begin()
	check(t, err)
	_, err = tx.Exec(schema)
	check(t, err)
	for _, step := range []func(*sql.Tx) error{migrateV2, migrateV3, migrateV4, migrateV5, migrateV6} {
		check(t, step(tx))
	}
	_, err = tx.Exec(`INSERT INTO users VALUES('admin','v6-hash','admin','secret',1,'created'),('reader','hash','auditor','',0,'created')`)
	check(t, err)
	check(t, tx.Commit())
	check(t, db.Close())
	t.Setenv("MOGATE_ADMIN_PASSWORD", "ignored")
	s := openStore(t, dir)
	var version int
	check(t, s.db.QueryRow("PRAGMA user_version").Scan(&version))
	admin, err := s.User("admin")
	check(t, err)
	reader, err := s.User("reader")
	check(t, err)
	if version != schemaVersion || s.FirstRun || s.InitialPassword != "" || admin.MustChangePassword || reader.MustChangePassword ||
		admin.PasswordHash != "v6-hash" || admin.TOTPSecret != "secret" || !admin.TOTPEnabled || reader.Role != "auditor" {
		t.Fatal("v6 migration changed existing credentials or required a password change")
	}
}

func TestUpgradeV7LegacyDatabaseWithWAL(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "aegis.db")
	current := filepath.Join(dir, "mogate.db")
	// Copy the main file and uncheckpointed WAL from a quiescent connection,
	// as they might appear after an abrupt stop of the old service.
	src := filepath.Join(t.TempDir(), "source.db")
	db, err := sql.Open("sqlite", src)
	check(t, err)
	defer db.Close()
	db.SetMaxOpenConns(1)
	_, err = db.Exec("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;")
	check(t, err)
	tx, err := db.Begin()
	check(t, err)
	_, err = tx.Exec(schema)
	check(t, err)
	for _, step := range []func(*sql.Tx) error{migrateV2, migrateV3, migrateV4, migrateV5, migrateV6, migrateV7} {
		check(t, step(tx))
	}
	_, err = tx.Exec(`INSERT INTO users(username,password_hash,role) VALUES ('owner','saved-hash','admin');
	INSERT INTO system_settings VALUES ('settings','{"block_page_title":"访问已被 AegisWAF 拦截"}'),('jwt_secret','saved-secret');
	INSERT INTO sites(id,data) VALUES ('site','{"id":"site","waiting_room":{"custom_subtitle":"AegisWAF 智能等候室保护中，请勿关闭页面"}}'),
	('custom','{"id":"custom","waiting_room":{"custom_subtitle":"自定义"}}');
	INSERT INTO engine_configs VALUES ('crowdsec',json_object('log_file_path',?));`, filepath.Join(dir, "crowdsec-waf.jsonl"))
	check(t, err)
	check(t, tx.Commit())
	for _, suffix := range []string{"", "-wal"} {
		contents, err := os.ReadFile(src + suffix)
		check(t, err)
		check(t, os.WriteFile(legacy+suffix, contents, 0600))
	}
	s := openStore(t, dir)
	if s.FirstRun || s.path != current {
		t.Fatal("legacy data not migrated")
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatal("legacy name still present", err)
	}
	var version int
	check(t, s.db.QueryRow("PRAGMA user_version").Scan(&version))
	state, err := s.EmergencyStatus()
	check(t, err)
	user, err := s.User("owner")
	check(t, err)
	settings, err := s.Settings()
	check(t, err)
	site, err := s.Site("site")
	check(t, err)
	custom, err := s.Site("custom")
	check(t, err)
	var cs model.CrowdSecConfig
	check(t, s.Engine("crowdsec", &cs))
	if version != schemaVersion || state.Active || user.PasswordHash != "saved-hash" || settings.BlockPageTitle != "访问已被 墨关 MoGate 拦截" ||
		site.WaitingRoom.CustomSubtitle != model.DefaultWaitingRoom().CustomSubtitle || custom.WaitingRoom.CustomSubtitle != "自定义" ||
		cs.LogFilePath != filepath.Join(dir, "crowdsec-mogate.jsonl") {
		t.Fatal(version, state, user.Username, settings.BlockPageTitle, site.WaitingRoom, custom.WaitingRoom, cs.LogFilePath)
	}
	check(t, s.Close())
	// A second legacy file must never take precedence over existing data.
	check(t, os.WriteFile(legacy, []byte("leave alone"), 0600))
	s = openStore(t, dir)
	secret, err := s.JWTSecret()
	check(t, err)
	untouched, err := os.ReadFile(legacy)
	check(t, err)
	if secret != "saved-secret" || string(untouched) != "leave alone" {
		t.Fatal("overwrote existing data")
	}
}

func TestUpgradeVersionEight(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, "mogate.db"))
	check(t, err)
	tx, err := db.Begin()
	check(t, err)
	_, err = tx.Exec(schema)
	check(t, err)
	for _, step := range []func(*sql.Tx) error{migrateV2, migrateV3, migrateV4, migrateV5, migrateV6, migrateV7} {
		check(t, step(tx))
	}
	check(t, migrateV8(tx, dir))
	_, err = tx.Exec(`INSERT INTO sites(id,data) VALUES
 ('old','{"id":"old","engines":{"coraza":true}}'),
 ('off','{"id":"off","engines":{"semantic":false}}')`)
	check(t, err)
	check(t, tx.Commit())
	check(t, db.Close())
	s := openStore(t, dir)
	var version int
	check(t, s.db.QueryRow("PRAGMA user_version").Scan(&version))
	var cfg model.SemanticConfig
	check(t, s.Engine("semantic", &cfg))
	old, err := s.Site("old")
	check(t, err)
	off, err := s.Site("off")
	check(t, err)
	if version != schemaVersion || cfg != model.DefaultSemanticConfig() || !old.Engines.Semantic || !old.Engines.Coraza || off.Engines.Semantic {
		t.Fatal(version, cfg, old.Engines, off.Engines)
	}
}

func checkFleetSchema(t *testing.T, s *Store) {
	t.Helper()
	var version, tables, columns, indexColumns int
	check(t, s.db.QueryRow("PRAGMA user_version").Scan(&version))
	check(t, s.db.QueryRow(`SELECT count(*) FROM sqlite_schema WHERE type='table'
 AND name IN ('fleet_nodes','fleet_join_tokens','fleet_state')`).Scan(&tables))
	check(t, s.db.QueryRow(`SELECT count(*) FROM pragma_table_info('attack_events')
 WHERE name IN ('node_id','node_name') AND type='TEXT' AND "notnull"=1 AND dflt_value=''''''`).Scan(&columns))
	check(t, s.db.QueryRow(`SELECT count(*) FROM pragma_index_xinfo('idx_events_node_time')
 WHERE (seqno=0 AND name='node_id') OR (seqno=1 AND name='timestamp' AND "desc"=1)`).Scan(&indexColumns))
	var revision, updated int64
	check(t, s.db.QueryRow("SELECT policy_revision,updated_at FROM fleet_state WHERE id='hub'").Scan(&revision, &updated))
	if version != schemaVersion || tables != 3 || columns != 2 || indexColumns != 2 || revision != 1 || updated != 0 {
		t.Fatal(version, tables, columns, indexColumns, revision, updated)
	}
}

func checkSessionSchema(t *testing.T, s *Store) {
	t.Helper()
	var version, columns, indexes int
	check(t, s.db.QueryRow("PRAGMA user_version").Scan(&version))
	check(t, s.db.QueryRow(`SELECT count(*) FROM pragma_table_info('revoked_sessions')
 WHERE (name='sid' AND type='TEXT' AND pk=1) OR (name='expires_at' AND type='INTEGER' AND "notnull"=1)`).Scan(&columns))
	check(t, s.db.QueryRow(`SELECT count(*) FROM pragma_index_info('idx_revoked_sessions_exp')
 WHERE seqno=0 AND name='expires_at'`).Scan(&indexes))
	if version != 11 || columns != 2 || indexes != 1 {
		t.Fatal(version, columns, indexes)
	}
}

func TestFreshVersionEleven(t *testing.T) {
	dir := t.TempDir()
	s := openStore(t, dir)
	if !s.FirstRun {
		t.Fatal("missing first-run marker")
	}
	checkFleetSchema(t, s)
	checkSessionSchema(t, s)
	_, err := s.BumpPolicyRevision()
	check(t, err)
	check(t, s.Close())
	s = openStore(t, dir)
	revision, err := s.PolicyRevision()
	check(t, err)
	if s.FirstRun || revision != 2 {
		t.Fatal("reopening reset the fleet state", revision)
	}
}

func TestUpgradeVersionTenAndSessionExpiry(t *testing.T) {
	dir := t.TempDir()
	s := openStore(t, dir)
	secret, err := s.JWTSecret()
	check(t, err)
	// Recreate the v10 layout in the temporary fixture.
	_, err = s.db.Exec("DROP TABLE revoked_sessions; PRAGMA user_version=10")
	check(t, err)
	check(t, s.Close())
	s = openStore(t, dir)
	checkSessionSchema(t, s)
	after, err := s.JWTSecret()
	check(t, err)
	if s.FirstRun || after != secret {
		t.Fatal("migration replaced existing credentials")
	}
	now := time.Now().UTC().Truncate(time.Second)
	exp := now.Add(time.Hour)
	check(t, s.RevokeSession("live", exp.Add(-time.Minute)))
	check(t, s.RevokeSession("live", exp))
	check(t, s.RevokeSession("earlier", exp.Add(-time.Minute)))
	for _, tc := range []struct {
		sid  string
		at   time.Time
		want bool
	}{{"missing", now, false}, {"live", exp.Add(-time.Second), true}, {"live", exp, false}} {
		got, err := s.IsSessionRevoked(tc.sid, tc.at)
		check(t, err)
		if got != tc.want {
			t.Fatalf("revocation for %q at %v = %v", tc.sid, tc.at, got)
		}
	}
	active, err := s.LoadRevokedSessions(exp.Add(-time.Minute))
	check(t, err)
	var n int
	check(t, s.db.QueryRow("SELECT count(*) FROM revoked_sessions").Scan(&n))
	if n != 1 || len(active) != 1 || !active["live"].Equal(exp) {
		t.Fatal("expected only the active revocation", active, n)
	}
}

func TestUpgradeVersionNine(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, "mogate.db"))
	check(t, err)
	tx, err := db.Begin()
	check(t, err)
	_, err = tx.Exec(schema)
	check(t, err)
	for _, step := range []func(*sql.Tx) error{migrateV2, migrateV3, migrateV4, migrateV5, migrateV6, migrateV7} {
		check(t, step(tx))
	}
	check(t, migrateV8(tx, dir))
	check(t, migrateV9(tx))
	_, err = tx.Exec(`INSERT INTO attack_events VALUES
 ('legacy',123,'site','old','192.0.2.1','CN','GET','example','/','coraza','SQLi','942100','reason',0,
 'blocked',403,2.5,'browser','sample','{}','body','raw',7,'hash','ja4','bot')`)
	check(t, err)
	check(t, tx.Commit())
	check(t, db.Close())
	s := openStore(t, dir)
	checkFleetSchema(t, s)
	event, err := s.Event("legacy")
	check(t, err)
	page, err := s.Events(model.EventFilter{NodeID: "local"})
	check(t, err)
	if s.FirstRun || page.Total != 1 || event.NodeID != "" || event.NodeName != "" ||
		event.RepeatCount != 7 || event.JA3Hash != "hash" || event.RawRequest != "raw" {
		t.Fatal("lost v9 event details or attribution", event)
	}
}
