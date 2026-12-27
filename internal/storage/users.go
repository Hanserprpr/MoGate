package storage

import (
	"errors"
	"time"
)

type UserInfo struct {
	Username    string `json:"username"`
	Role        string `json:"role"`
	TOTPEnabled bool   `json:"totp_enabled"`
	CreatedAt   string `json:"created_at"`
}

var (
	ErrLastAdmin     = errors.New("cannot remove the last administrator")
	ErrDuplicateUser = errors.New("username already exists")
)

func (s *Store) Users() ([]UserInfo, error) {
	rows, err := s.db.Query("SELECT username,role,totp_enabled,created_at FROM users ORDER BY username")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var users []UserInfo
	for rows.Next() {
		var u UserInfo
		if err := rows.Scan(&u.Username, &u.Role, &u.TOTPEnabled, &u.CreatedAt); err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

func (s *Store) CreateUser(name, role, hash string) error {
	err := changed(s.db.Exec("INSERT INTO users(username,role,password_hash,created_at) VALUES(?,?,?,?) ON CONFLICT(username) DO NOTHING", name, role, hash, time.Now().UTC().Format(time.RFC3339)))
	if errors.Is(err, ErrNotFound) {
		return ErrDuplicateUser
	}
	return err
}

// Keep the last-admin condition in the mutation itself, even if a second
// control plane is concurrently writing the same SQLite database.
func (s *Store) ChangeUser(name, role, hash string, remove bool) error {
	const guard = ` WHERE username=? AND (? OR role!='admin' OR EXISTS(SELECT 1 FROM users WHERE role='admin' AND username!=?))`
	var err error
	if remove {
		err = changed(s.db.Exec("DELETE FROM users"+guard, name, false, name))
	} else {
		err = changed(s.db.Exec(`UPDATE users SET role=coalesce(nullif(?,''),role),
 password_hash=coalesce(nullif(?,''),password_hash),
 must_change_password=CASE WHEN ?='' THEN must_change_password ELSE 0 END`+guard, role, hash, hash, name, role == "" || role == "admin", name))
	}
	if errors.Is(err, ErrNotFound) {
		if _, lookup := s.User(name); lookup == nil {
			return ErrLastAdmin
		}
	}
	return err
}
