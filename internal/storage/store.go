// Package storage persists 墨关 MoGate's configuration and telemetry in SQLite.
package storage

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
	"mogate/internal/model"
)

var ErrNotFound = sql.ErrNoRows

type Store struct {
	FirstRun        bool
	InitialPassword string `json:"-"` // Only populated on the opening that generated it.
	db              *sql.DB
	path            string

	// Never hold mu during database calls. The data plane only takes this
	// lock to update a counter or attempt a nonblocking channel send.
	mu              sync.Mutex
	closed          bool
	counters        map[minute]counts
	events          chan model.AttackEvent
	aggregateWindow time.Duration
	floods          map[floodKey]*flood
	pending         map[eventKey]*flood
	flush           chan chan error
	stop            chan struct{}
	done            chan struct{}
	closeOnce       sync.Once
	closeErr        error
}

const schemaVersion = 11

// New databases start with the original schema and run every migration in
// the same transaction, keeping their schema identical to upgraded stores.
const schema = `
CREATE TABLE users (username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, role TEXT NOT NULL);
CREATE TABLE sites (id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE ip_rules (id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE coraza_groups (id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE custom_rules (id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE cc_rules (id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE engine_configs (id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE system_settings (id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE attack_events (
    id TEXT PRIMARY KEY, timestamp INTEGER NOT NULL, site_id TEXT NOT NULL,
    site_name TEXT NOT NULL, client_ip TEXT NOT NULL, country TEXT NOT NULL,
    method TEXT NOT NULL, host TEXT NOT NULL, uri TEXT NOT NULL, engine TEXT NOT NULL,
    attack_type TEXT NOT NULL, rule_id TEXT NOT NULL, rule_msg TEXT NOT NULL,
    ml_score REAL NOT NULL, action TEXT NOT NULL, status_code INTEGER NOT NULL,
    latency_ms REAL NOT NULL, user_agent TEXT NOT NULL, matched_payload TEXT NOT NULL,
    headers TEXT NOT NULL, request_body TEXT NOT NULL, raw_request TEXT NOT NULL
);
CREATE INDEX events_time ON attack_events(timestamp DESC);
CREATE INDEX events_site ON attack_events(site_id, timestamp DESC);
CREATE INDEX events_ip ON attack_events(client_ip, timestamp DESC);
CREATE INDEX events_engine ON attack_events(engine, timestamp DESC);
CREATE TABLE metric_buckets (
    minute INTEGER NOT NULL, site_id TEXT NOT NULL, requests INTEGER NOT NULL,
    blocked INTEGER NOT NULL, latency_ns INTEGER NOT NULL,
    PRIMARY KEY (minute,site_id)
) WITHOUT ROWID;
PRAGMA user_version=1;`

// InitOptions only applies when creating a new database.
type InitOptions struct {
	AdminPassword string
	DemoUpstream  string
	NoDemoSite    bool
}

func Open(dataDir string) (*Store, error) {
	return OpenWithOptions(dataDir, InitOptions{AdminPassword: os.Getenv("MOGATE_ADMIN_PASSWORD")})
}

func OpenWithOptions(dataDir string, opts InitOptions) (*Store, error) {
	dir, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "mogate.db")
	if err := migrateDatabaseFile(dir, path); err != nil {
		return nil, fmt.Errorf("migrate legacy database: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	// NORMAL and busy_timeout are per connection, including future ones.
	dsn := url.URL{Scheme: "file", Path: filepath.ToSlash(path)}
	q := dsn.Query()
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "synchronous(NORMAL)")
	q.Set("_txlock", "immediate")
	dsn.RawQuery = q.Encode()
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)
	s := &Store{db: db, path: path, events: make(chan model.AttackEvent, 4096),
		counters: make(map[minute]counts), flush: make(chan chan error), stop: make(chan struct{}), done: make(chan struct{})}
	if err = s.initialize(dataDir, opts); err != nil {
		db.Close()
		return nil, fmt.Errorf("initialize storage: %w", err)
	}
	settings, err := s.Settings()
	if err != nil && !errors.Is(err, ErrNotFound) {
		db.Close()
		return nil, err
	}
	s.SetAggregateWindow(settings.EventAggregateWindowSec)
	go s.runWriter()
	return s, nil
}

func (s *Store) initialize(dataDir string, opts InitOptions) error {
	var mode string
	if err := s.db.QueryRow("PRAGMA journal_mode=WAL").Scan(&mode); err != nil {
		return err
	}
	if !strings.EqualFold(mode, "wal") {
		return fmt.Errorf("expected WAL journal, got %s", mode)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err = tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	switch version {
	case 0:
		if _, err = tx.Exec(schema); err != nil {
			return err
		}
		if err = seedDefaults(tx, dataDir, opts); err != nil {
			return err
		}
		s.FirstRun = true
		fallthrough
	case 1:
		if err = migrateV2(tx); err != nil {
			return err
		}
		fallthrough
	case 2:
		if err = migrateV3(tx); err != nil {
			return err
		}
		fallthrough
	case 3:
		if err = migrateV4(tx); err != nil {
			return err
		}
		fallthrough
	case 4:
		if err = migrateV5(tx); err != nil {
			return err
		}
		fallthrough
	case 5:
		if err = migrateV6(tx); err != nil {
			return err
		}
		fallthrough
	case 6:
		if err = migrateV7(tx); err != nil {
			return err
		}
		fallthrough
	case 7:
		if err = migrateV8(tx, dataDir); err != nil {
			return err
		}
		fallthrough
	case 8:
		if err = migrateV9(tx); err != nil {
			return err
		}
		fallthrough
	case 9:
		if err = migrateV10(tx); err != nil {
			return err
		}
		fallthrough
	case 10:
		if err = migrateV11(tx); err != nil {
			return err
		}
		if s.FirstRun {
			if err = s.seedAdmin(tx, opts.AdminPassword); err != nil {
				return err
			}
		}
		fallthrough
	case schemaVersion:
		if _, err = tx.Exec(fleetTrafficSchema + ";" + timingSchema + ";" + smartBanSchema); err != nil {
			return err
		}
		return tx.Commit()
	default:
		return fmt.Errorf("unsupported database version %d", version)
	}
}

// Sample uniformly from the allowed alphabet, retrying the whole password
// until all four classes are present. No class has a predictable position.
func randomPassword() (string, error) {
	const upper, lower, digits, symbols = "ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnopqrstuvwxyz", "23456789", "!@#$%^*_-"
	const alphabet = upper + lower + digits + symbols
	limit := big.NewInt(int64(len(alphabet)))
	var buf [16]byte
	for {
		for i := range buf {
			n, err := rand.Int(rand.Reader, limit)
			if err != nil {
				return "", err
			}
			buf[i] = alphabet[n.Int64()]
		}
		password := string(buf[:])
		if strings.ContainsAny(password, upper) && strings.ContainsAny(password, lower) &&
			strings.ContainsAny(password, digits) && strings.ContainsAny(password, symbols) {
			return password, nil
		}
	}
}

// Seed the account after migrations so the hash and first-login flag are
// inserted together, in the same transaction as all other defaults.
func (s *Store) seedAdmin(tx *sql.Tx, password string) error {
	generated := password == ""
	if generated {
		var err error
		password, err = randomPassword()
		if err != nil {
			return err
		}
		s.InitialPassword = password
	} else if len(password) < 8 || len(password) > 72 {
		return errors.New("initial admin password must be 8-72 bytes")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO users(username,password_hash,role,created_at,must_change_password)
 VALUES ('admin',?,'admin',?,?)`, string(hash), time.Now().UTC().Format(time.RFC3339), generated)
	return err
}

func seedDemoSite(tx *sql.Tx, upstream string) error {
	if upstream == "" {
		upstream = "http://127.0.0.1:9443/internal/echo"
	}
	now := time.Now().UTC()
	site := model.Site{
		CertStatus: "none", WaitingRoom: model.DefaultWaitingRoom(), DynamicEncrypt: model.DefaultDynamicEncrypt(),
		ID: "site-1", Name: "默认演示站点", Domains: []string{"localhost", "127.0.0.1", "demo.local"},
		ListenPort: 8080, Upstream: upstream, Mode: "protect", Enabled: true,
		CreatedAt: now, UpdatedAt: now,
	}
	site.Engines.Coraza = true
	site.Engines.Semantic = true
	site.Engines.CC = true
	model.NormalizeSite(&site)
	return put(tx, "sites", site.ID, site)
}

func seedDefaults(tx *sql.Tx, dataDir string, opts InitOptions) error {
	if !opts.NoDemoSite {
		if err := seedDemoSite(tx, opts.DemoUpstream); err != nil {
			return err
		}
	}
	settings := model.Settings{MaxConnsPerIP: 128,
		BlockPageTitle: "访问已被 墨关 MoGate 拦截", BlockPageSubtitle: "如有疑问，请联系站点管理员并提供请求 ID。",
		ACMEStaging: true, ACMEHTTPPort: 80, AlertMinIntervalSec: 60,
		LogRetentionDays: 30, AlertWebhookType: "generic",
	}
	model.NormalizeSettings(&settings)
	if err := put(tx, "system_settings", "settings", settings); err != nil {
		return err
	}
	configs := map[string]any{
		"semantic":   model.DefaultSemanticConfig(),
		"coraza":     model.CorazaConfig{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5},
		"crowdsec":   model.CrowdSecConfig{LAPIURL: "http://127.0.0.1:8081", PollIntervalSec: 10, LogFilePath: filepath.Join(dataDir, "crowdsec-mogate.jsonl")},
		"openappsec": model.OpenAppSecConfig{Mode: "detect", ConfidenceThreshold: 0.75, ModelTier: "basic"},
		"cc":         model.CCConfig{Enabled: true},
	}
	for name, cfg := range configs {
		if err := put(tx, "engine_configs", name, cfg); err != nil {
			return err
		}
	}
	for _, g := range []struct{ id, name, file string }{
		{"sqli", "SQL 注入防护", "942"}, {"xss", "跨站脚本防护", "941"},
		{"rce", "远程命令执行防护", "932"}, {"lfi", "本地文件包含防护", "930"},
		{"rfi", "远程文件包含防护", "931"}, {"php", "PHP 攻击防护", "933"},
		{"nodejs", "Node.js 攻击防护", "934"}, {"java", "Java 攻击防护", "944"},
		{"scanner", "扫描器检测", "913"}, {"protocol", "协议异常检测", "920"},
	} {
		group := model.CorazaGroup{ID: g.id, Name: g.name, CRSFile: "REQUEST-" + g.file, Enabled: true}
		if err := put(tx, "coraza_groups", g.id, group); err != nil {
			return err
		}
	}
	return nil
}

// JWTSecret only generates a key when the caller needs a database-backed secret.
// A concurrent first read cannot overwrite a key already in use.
func (s *Store) JWTSecret() (string, error) {
	var secret string
	err := s.db.QueryRow("SELECT data FROM system_settings WHERE id='jwt_secret'").Scan(&secret)
	if !errors.Is(err, ErrNotFound) {
		return secret, err
	}
	b := make([]byte, 32)
	rand.Read(b)
	if _, err = s.db.Exec("INSERT INTO system_settings VALUES ('jwt_secret',?) ON CONFLICT DO NOTHING", base64.RawURLEncoding.EncodeToString(b)); err != nil {
		return "", err
	}
	err = s.db.QueryRow("SELECT data FROM system_settings WHERE id='jwt_secret'").Scan(&secret)
	return secret, err
}

func (s *Store) SizeMB() float64 {
	var size int64
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if info, err := os.Stat(s.path + suffix); err == nil {
			size += info.Size()
		}
	}
	return float64(size) / (1 << 20)
}

func (s *Store) DataDir() string { return filepath.Dir(s.path) }
