package storage

import (
	"database/sql"
	"errors"
	"time"
)

// Expiration uses Unix seconds, matching the signed JWT exp claim. Reclaim
// expired rows on logout and startup without a separate background writer.
func (s *Store) RevokeSession(sid string, expiresAt time.Time) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("INSERT OR REPLACE INTO revoked_sessions(sid,expires_at) VALUES(?,?)", sid, expiresAt.Unix()); err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM revoked_sessions WHERE expires_at<=?", time.Now().Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) IsSessionRevoked(sid string, now time.Time) (bool, error) {
	var found int
	err := s.db.QueryRow("SELECT 1 FROM revoked_sessions WHERE sid=? AND expires_at>?", sid, now.Unix()).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (s *Store) LoadRevokedSessions(now time.Time) (map[string]time.Time, error) {
	if _, err := s.db.Exec("DELETE FROM revoked_sessions WHERE expires_at<=?", now.Unix()); err != nil {
		return nil, err
	}
	rows, err := s.db.Query("SELECT sid,expires_at FROM revoked_sessions WHERE expires_at>?", now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	active := make(map[string]time.Time)
	for rows.Next() {
		var sid string
		var exp int64
		if err := rows.Scan(&sid, &exp); err != nil {
			return nil, err
		}
		active[sid] = time.Unix(exp, 0).UTC()
	}
	return active, rows.Err()
}
