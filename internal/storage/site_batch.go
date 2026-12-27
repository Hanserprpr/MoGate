package storage

import (
	"encoding/json"
	"errors"
	"time"

	"mogate/internal/model"
)

// ChangeSiteBatch updates only the requested field and timestamp. Preserving
// the rest of the JSON also keeps extension fields unknown to this binary.
func (s *Store) ChangeSiteBatch(ids []string, enabled *bool, mode *string, now time.Time) error {
	if len(ids) == 0 || (enabled == nil) == (mode == nil) || mode != nil && !model.ValidSiteMode(*mode) {
		return errors.New("invalid site batch")
	}
	patch, err := json.Marshal(struct {
		Enabled   *bool     `json:"enabled,omitempty"`
		Mode      *string   `json:"mode,omitempty"`
		UpdatedAt time.Time `json:"updated_at"`
	}{enabled, mode, now})
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, id := range ids {
		res, err := tx.Exec("UPDATE sites SET data=json_patch(data,?) WHERE id=?", string(patch), id)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return ErrNotFound
		}
	}
	var revision int64
	if err := tx.QueryRow("UPDATE fleet_state SET policy_revision=policy_revision+1,updated_at=? WHERE id='hub' RETURNING policy_revision", now.UnixNano()).Scan(&revision); err != nil {
		return err
	}
	return tx.Commit()
}
