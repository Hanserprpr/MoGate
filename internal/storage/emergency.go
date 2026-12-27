package storage

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"mogate/internal/model"
)

var (
	ErrEmergencyActive = errors.New("紧急防护已在运行中，请先恢复常态")
	ErrEmergencySites  = errors.New("请选择有效站点，或至少启用一个站点")
)

// Keep the private rollback data separate from the public status. Raw values
// preserve null, missing fields and extensions unknown to this binary.
type emergencyState struct {
	model.EmergencyStatus
	Snapshots map[string]map[string]json.RawMessage `json:"snapshots"`
	RuleIDs   []string                              `json:"cc_rule_ids"`
}

var emergencyFields = [...]string{"mode", "engines", "bot_challenge", "waiting_room", "geo"}

func (s *Store) EmergencyStatus() (model.EmergencyStatus, error) {
	var status model.EmergencyStatus
	err := s.get("emergency_state", "active", &status)
	if errors.Is(err, ErrNotFound) {
		return model.InactiveEmergency(), nil
	}
	return status, err
}

// ChangeEmergency stages the entire transition in one BEGIN IMMEDIATE.
// The caller prepares both runtime snapshots and calls commit only once
// all listeners are ready. Any earlier error rolls back every staged row.
func (s *Store) ChangeEmergency(next model.EmergencyStatus, policy model.Policy, apply func(model.Policy, func() error) error) (model.EmergencyStatus, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return next, err
	}
	defer tx.Rollback()
	var raw []byte
	err = tx.QueryRow("SELECT data FROM emergency_state WHERE id='active'").Scan(&raw)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return next, err
	}
	if next.Active {
		if err == nil {
			return next, ErrEmergencyActive
		}
		if len(next.SiteIDs) == 0 {
			next.SiteIDs, err = queryRowsFrom(tx, "SELECT id FROM sites WHERE json_extract(data,'$.enabled')=1 AND json_extract(data,'$.stream') IS NULL ORDER BY rowid", func(rows *sql.Rows, id *string) error { return rows.Scan(id) })
			if err != nil {
				return next, err
			}
		}
		if len(next.SiteIDs) == 0 {
			return next, ErrEmergencySites
		}
		if err = enableEmergency(tx, next); err != nil {
			return next, err
		}
	} else {
		if errors.Is(err, ErrNotFound) {
			return model.InactiveEmergency(), nil
		}
		var saved emergencyState
		if err = json.Unmarshal(raw, &saved); err != nil {
			return next, err
		}
		if err = restoreEmergency(tx, saved); err != nil {
			return next, err
		}
	}
	sites, err := listFrom[model.Site](tx, "sites")
	if err != nil {
		return next, err
	}
	for i := range sites {
		model.NormalizeSite(&sites[i])
	}
	rules, err := listFrom[model.CCRule](tx, "cc_rules")
	if err != nil {
		return next, err
	}
	policy.Sites, policy.CCRules, policy.EmergencySites = sites, rules, next.SiteIDs
	return next, apply(policy, tx.Commit)
}

func enableEmergency(tx *sql.Tx, status model.EmergencyStatus) error {
	state := emergencyState{EmergencyStatus: status, Snapshots: make(map[string]map[string]json.RawMessage), RuleIDs: []string{}}
	opt := status.Options
	// A merge patch also handles absent or null legacy engine objects.
	patch := map[string]any{
		"mode":    "protect",
		"engines": map[string]bool{"coraza": true, "cc": true},
	}
	if opt.EnableChallenge {
		patch["bot_challenge"] = map[string]any{"enabled": true, "always_on": true, "mode": opt.ChallengeMode}
	}
	if opt.EnableWaitingRoom {
		patch["waiting_room"] = map[string]bool{"enabled": true}
	}
	payload, err := json.Marshal(patch)
	if err != nil {
		return err
	}
	update := "UPDATE sites SET data=json_patch(data,?) WHERE id=?"
	if opt.CNOnly {
		update = `UPDATE sites SET data=json_set(json_patch(data,?), '$.geo',
		 json('{"enabled":true,"mode":"whitelist","countries":["CN"],"action":"block"}')) WHERE id=?`
	}
	for _, id := range status.SiteIDs {
		if id == "" || state.Snapshots[id] != nil {
			return ErrEmergencySites
		}
		var data []byte
		if err := tx.QueryRow("SELECT data FROM sites WHERE id=? AND json_extract(data,'$.stream') IS NULL", id).Scan(&data); err != nil {
			if errors.Is(err, ErrNotFound) {
				return ErrEmergencySites
			}
			return err
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(data, &fields); err != nil {
			return err
		}
		snapshot := make(map[string]json.RawMessage)
		for _, key := range emergencyFields {
			if value, ok := fields[key]; ok {
				snapshot[key] = value
			}
		}
		state.Snapshots[id] = snapshot
		if err := changed(tx.Exec(update, string(payload), id)); err != nil {
			return err
		}
		if opt.TightenCC {
			rule := model.CCRule{
				ID: model.NewID("emergency-cc"), Name: "紧急防护 CC", SiteID: id, Enabled: true,
				KeyType: "ip", PathPattern: "*", Action: "block",
				MaxRequests: opt.CCMaxRequests, WindowSeconds: opt.CCWindowSeconds,
			}
			if err := put(tx, "cc_rules", rule.ID, rule); err != nil {
				return err
			}
			state.RuleIDs = append(state.RuleIDs, rule.ID)
		}
	}
	return put(tx, "emergency_state", "active", state)
}

func restoreEmergency(tx *sql.Tx, state emergencyState) error {
	if !state.Active || len(state.SiteIDs) == 0 || len(state.SiteIDs) != len(state.Snapshots) {
		return errors.New("invalid emergency snapshot")
	}
	for _, id := range state.SiteIDs {
		snapshot := state.Snapshots[id]
		if snapshot == nil {
			return fmt.Errorf("missing emergency snapshot for %s", id)
		}
		// Only these five keys are owned by emergency mode. Preserve edits to
		// routing, certificates and other site fields made while it was active.
		expr := "data"
		var args []any
		for _, key := range emergencyFields {
			if v, ok := snapshot[key]; ok {
				expr = "json_set(" + expr + ",'$." + key + "',json(?))"
				args = append(args, string(v))
			} else {
				expr = "json_remove(" + expr + ",'$." + key + "')"
			}
		}
		if err := changed(tx.Exec("UPDATE sites SET data="+expr+" WHERE id=?", append(args, id)...)); err != nil {
			return err
		}
	}
	for _, id := range state.RuleIDs {
		if _, err := tx.Exec("DELETE FROM cc_rules WHERE id=?", id); err != nil {
			return err
		}
	}
	return changed(tx.Exec("DELETE FROM emergency_state WHERE id='active'"))
}
