package storage

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"mogate/internal/model"
)

// Leave room for rules and other settings in the agent's 64 MiB snapshot.
const maxFleetSiteBytes = 32 << 20

var ErrFleetImportSize = errors.New("节点站点配置超过 32 MiB，无法继续导入")

// ImportFleetSites checks current ownership and all listener reservations in
// the same transaction as the inserts, audit record and policy revision.
// Previews and conflicts return the current revision without mutating state.
func (s *Store) ImportFleetSites(nodeID string, in model.FleetImportRequest, clientIP string) (model.FleetImportResponse, error) {
	out := model.FleetImportResponse{NodeID: nodeID, DryRun: in.DryRun, Conflicts: []int{}}
	tx, err := s.db.Begin()
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	var emergency bool
	err = tx.QueryRow(`SELECT policy_revision, EXISTS(SELECT 1 FROM emergency_state WHERE id='active')
		FROM fleet_state WHERE id='hub' AND EXISTS(SELECT 1 FROM fleet_nodes WHERE id=?)`, nodeID).Scan(&out.PolicyRevision, &emergency)
	if err != nil {
		return out, err
	}
	if !in.DryRun && emergency {
		return out, ErrEmergencyActive
	}
	var bindings model.ListenerSet
	remaining := maxFleetSiteBytes
	_, err = queryRowsFrom(tx, `SELECT data FROM sites WHERE json_extract(data,'$.node_id') IN (?, '*')`,
		func(rows *sql.Rows, site *model.Site) error {
			var raw []byte
			if err := rows.Scan(&raw); err != nil {
				return err
			}
			if err := json.Unmarshal(raw, site); err != nil {
				return err
			}
			model.NormalizeSite(site)
			bindings.Add(*site)
			remaining -= len(raw)
			return nil
		}, nodeID)
	if err != nil {
		return out, err
	}
	for i, site := range in.Sites {
		if site.NodeID != nodeID || site.Enabled || nodeID == "" || nodeID == "*" || nodeID == "local" {
			return out, errors.New("invalid fleet import ownership")
		}
		if bindings.Conflict(site) != "" {
			out.Conflicts = append(out.Conflicts, i)
			continue
		}
		bindings.Add(site)
	}
	if in.DryRun || len(out.Conflicts) > 0 {
		return out, nil
	}

	now := time.Now().UTC()
	for _, site := range in.Sites {
		site.ID = model.NewID("site")
		site.CreatedAt, site.UpdatedAt = now, now
		raw, err := json.Marshal(site)
		if err != nil {
			return out, err
		}
		remaining -= len(raw)
		if remaining < 0 {
			return out, ErrFleetImportSize
		}
		if _, err := tx.Exec("INSERT INTO sites(id,data) VALUES(?,?)", site.ID, string(raw)); err != nil {
			return out, err
		}
	}
	err = tx.QueryRow(`UPDATE fleet_state SET policy_revision=policy_revision+1,updated_at=?
		WHERE id='hub' RETURNING policy_revision`, now.UnixNano()).Scan(&out.PolicyRevision)
	if err != nil {
		return out, err
	}
	if err := recordAudit(tx, AuditLog{
		Action: "fleet.node.import.nginx", Username: nodeID, Target: nodeID,
		ClientIP: clientIP, Detail: fmt.Sprintf("count=%d revision=%d", len(in.Sites), out.PolicyRevision), Status: "success",
	}); err != nil {
		return out, err
	}
	if err := tx.Commit(); err != nil {
		return out, err
	}
	out.Imported = len(in.Sites)
	return out, nil
}
