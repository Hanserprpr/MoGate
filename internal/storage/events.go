package storage

import (
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"mogate/internal/model"
)

const summaryColumns = `id,timestamp,site_id,site_name,client_ip,country,method,host,uri,engine,
attack_type,rule_id,rule_msg,ml_score,action,status_code,latency_ms,repeat_count,ja3_hash,ja4,bot_fingerprint,node_id,node_name`

func queryRows[T any](s *Store, query string, scan func(*sql.Rows, *T) error, args ...any) ([]T, error) {
	return queryRowsFrom(s.db, query, scan, args...)
}

type queryer interface {
	Query(string, ...any) (*sql.Rows, error)
}

func queryRowsFrom[T any](db queryer, query string, scan func(*sql.Rows, *T) error, args ...any) ([]T, error) {
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]T, 0)
	for rows.Next() {
		var item T
		if err = scan(rows, &item); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

type scanner interface{ Scan(...any) error }

func scanEvent(row scanner, e *model.AttackEvent, detail bool) error {
	var timestamp int64
	var headers []byte
	fields := []any{&e.ID, &timestamp, &e.SiteID, &e.SiteName, &e.ClientIP, &e.Country, &e.Method, &e.Host, &e.URI, &e.Engine,
		&e.AttackType, &e.RuleID, &e.RuleMsg, &e.MLScore, &e.Action, &e.StatusCode, &e.LatencyMS, &e.RepeatCount, &e.JA3Hash, &e.JA4, &e.BotFingerprint, &e.NodeID, &e.NodeName}
	if detail {
		fields = append(fields, &e.UserAgent, &e.MatchedPayload, &headers, &e.RequestBody, &e.RawRequest)
	}
	if err := row.Scan(fields...); err != nil {
		return err
	}
	e.Timestamp = time.Unix(0, timestamp).UTC()
	if detail {
		return json.Unmarshal(headers, &e.Headers)
	}
	return nil
}

func (s *Store) Event(id string) (model.AttackEvent, error) {
	var event model.AttackEvent
	// SSE may show an increment to a previously persisted row. Wait for
	// pending count updates as well as first inserts before serving its detail.
	if err := s.Flush(); err != nil {
		return event, err
	}
	row := s.db.QueryRow("SELECT "+summaryColumns+",user_agent,matched_payload,headers,request_body,raw_request FROM attack_events WHERE id=?", id)
	err := scanEvent(row, &event, true)
	return event, err
}

// scopeEvents appends to a query that already has a WHERE clause.
func scopeEvents(from string, args []any, nodeID string) (string, []any) {
	switch nodeID {
	case "":
		return from, args
	case "local":
		return from + " AND node_id=''", args
	default:
		return from + " AND node_id=?", append(args, nodeID)
	}
}

func (s *Store) Events(f model.EventFilter) (model.EventPage, error) {
	if f.Page < 1 {
		f.Page = 1
	}
	if f.PageSize < 1 {
		f.PageSize = 20
	}
	if f.PageSize > 500 {
		f.PageSize = 500
	}
	page := model.EventPage{Page: f.Page, PageSize: f.PageSize, Items: []model.AttackEvent{}}
	where := []string{"1=1"}
	var args []any
	for _, pair := range [][2]string{{"engine", f.Engine}, {"attack_type", f.AttackType}, {"action", f.Action}, {"client_ip", f.IP}, {"site_id", f.SiteID}} {
		if pair[1] != "" {
			where = append(where, pair[0]+"=?")
			args = append(args, pair[1])
		}
	}
	if !f.Start.IsZero() {
		where = append(where, "timestamp>=?")
		args = append(args, f.Start.UnixNano())
	}
	if !f.End.IsZero() {
		where = append(where, "timestamp<=?")
		args = append(args, f.End.UnixNano())
	}
	if f.Q != "" {
		// Literal substring matching, including underscores and percent signs.
		where = append(where, `instr(lower(id||' '||site_name||' '||host||' '||client_ip||' '||method||' '||
             uri||' '||attack_type||' '||rule_id||' '||rule_msg||' '||matched_payload||' '||user_agent||' '||node_name),lower(?))>0`)
		args = append(args, f.Q)
	}
	from, args := scopeEvents(" FROM attack_events WHERE "+strings.Join(where, " AND "), args, f.NodeID)
	err := s.db.QueryRow("SELECT COUNT(*)"+from, args...).Scan(&page.Total)
	if err != nil || page.Total == 0 || int64(f.Page-1) > (page.Total-1)/int64(f.PageSize) {
		return page, err
	}
	args = append(args, f.PageSize, (f.Page-1)*f.PageSize)
	page.Items, err = queryRows(s, "SELECT "+summaryColumns+from+" ORDER BY timestamp DESC, rowid DESC LIMIT ? OFFSET ?", func(rows *sql.Rows, e *model.AttackEvent) error {
		return scanEvent(rows, e, false)
	}, args...)
	return page, err
}
