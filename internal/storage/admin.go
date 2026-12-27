package storage

import (
	"database/sql"
	"encoding/json"

	"mogate/internal/model"
)

// Local administration can run alongside the daemon. Hold a single SQLite
// write transaction across the read, update and credential-free audit entry.
func (s *Store) adminChange(action, target string, change func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := change(tx); err != nil {
		return err
	}
	if err := recordAudit(tx, AuditLog{Username: "admin", ClientIP: "local",
		Action: action, Target: target, Detail: "mogate CLI", Status: "success"}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ResetAdminPassword(hash string) error {
	return s.adminChange("auth.password", "admin", func(tx *sql.Tx) error {
		return changed(tx.Exec("UPDATE users SET password_hash=?,must_change_password=0 WHERE username='admin'", hash))
	})
}

func EditEngine[T any](s *Store, name string, edit func(*T) error) error {
	return s.adminChange("engine."+name+".update", name, func(tx *sql.Tx) error {
		var data []byte
		if err := tx.QueryRow("SELECT data FROM engine_configs WHERE id=?", name).Scan(&data); err != nil {
			return err
		}
		var cfg T
		if err := json.Unmarshal(data, &cfg); err != nil {
			return err
		}
		if err := edit(&cfg); err != nil {
			return err
		}
		return put(tx, "engine_configs", name, cfg)
	})
}

// SetTOTP uses compare-and-swap to avoid replacing credentials changed under
// an authenticated request by a concurrent password reset or local recovery.
func (s *Store) SetTOTP(u model.User, secret string) error {
	return changed(s.db.Exec(`UPDATE users SET totp_secret=?,totp_enabled=?
 WHERE username=? AND password_hash=? AND totp_secret=? AND totp_enabled=?`,
		secret, secret != "", u.Username, u.PasswordHash, u.TOTPSecret, u.TOTPEnabled))
}

func (s *Store) DisableAdmin2FA() error {
	return s.adminChange("auth.2fa.disable", "admin", func(tx *sql.Tx) error {
		return changed(tx.Exec("UPDATE users SET totp_secret='',totp_enabled=0 WHERE username='admin'"))
	})
}
