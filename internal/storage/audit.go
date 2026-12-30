package storage

import (
	"database/sql"
	"time"

	"mogate/internal/model"
)

// AuditLog contains only the action and selected identifiers, never a raw
// request, an authentication credential, or a configuration snapshot.
type AuditLog struct {
	ID        string    `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	Username  string    `json:"username"`
	ClientIP  string    `json:"client_ip"`
	Action    string    `json:"action"`
	Target    string    `json:"target"`
	Detail    string    `json:"detail"`
	Status    string    `json:"status"`
}

type AuditPage struct {
	Items    []AuditLog `json:"items"`
	Total    int64      `json:"total"`
	Page     int        `json:"page"`
	PageSize int        `json:"page_size"`
}

// RecordAudit is synchronous so a follow-up read includes the completed action.
func (s *Store) RecordAudit(entry AuditLog) error {
	return recordAudit(s.db, entry)
}

func recordAudit(db executor, entry AuditLog) error {
	_, err := db.Exec(`INSERT INTO audit_logs
		(id,timestamp,username,client_ip,action,target,detail,status)
		VALUES(?,?,?,?,?,?,?,?)`, model.NewID("aud"), time.Now().UnixNano(),
		entry.Username, entry.ClientIP, entry.Action, entry.Target, entry.Detail, entry.Status)
	return err
}

func (s *Store) AuditLogs(page, size int, action, q string) (AuditPage, error) {
	return s.AuditRange(page, size, action, q, "", time.Time{}, time.Time{})
}
func (s *Store) AuditRange(page, size int, action, q, user string, start, end time.Time) (AuditPage, error) {
	if size < 1 {
		size = 20
	}
	size = min(size, 500)
	page = max(page, 1)
	result := AuditPage{Items: []AuditLog{}, Page: page, PageSize: size}
	from := " FROM audit_logs WHERE 1=1"
	var args []any
	if user != "" {
		from += " AND username=?"
		args = append(args, user)
	}
	if !start.IsZero() {
		from += " AND timestamp>=?"
		args = append(args, start.UnixNano())
	}
	if !end.IsZero() {
		from += " AND timestamp<=?"
		args = append(args, end.UnixNano())
	}
	if action != "" {
		from += " AND action=?"
		args = append(args, action)
	}
	if q != "" {
		from += ` AND instr(lower(id||' '||username||' '||client_ip||' '||action||' '||
			target||' '||detail||' '||status),lower(?))>0`
		args = append(args, q)
	}
	err := s.db.QueryRow("SELECT COUNT(*)"+from, args...).Scan(&result.Total)
	if err != nil || result.Total == 0 || int64(page-1) > (result.Total-1)/int64(size) {
		return result, err
	}
	args = append(args, size, int64(page-1)*int64(size))
	result.Items, err = queryRows(s, `SELECT id,timestamp,username,client_ip,action,target,detail,status`+from+
		" ORDER BY timestamp DESC,rowid DESC LIMIT ? OFFSET ?", func(rows *sql.Rows, e *AuditLog) error {
		var ns int64
		if err := rows.Scan(&e.ID, &ns, &e.Username, &e.ClientIP, &e.Action, &e.Target, &e.Detail, &e.Status); err != nil {
			return err
		}
		e.Timestamp = time.Unix(0, ns).UTC()
		return nil
	}, args...)
	return result, err
}
