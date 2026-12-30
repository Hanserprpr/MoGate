package crowdsec

import (
	"errors"

	"mogate/internal/model"
)

// Only expose a version after the first successful poll. A restarting Hub
// with an unavailable LAPI must not clear a healthy node's existing cache.
func (b *Bouncer) FleetState() model.FleetCrowdSec {
	h := b.Status()
	s := model.FleetCrowdSec{Status: h.Status, LastSync: h.LastSync}
	if d := b.Cache.data.Load(); d != nil && !h.LastSync.IsZero() {
		s.Version, s.Count = d.version, len(d.decisions)
	}
	return s
}

// Both fields come from the same immutable publication. The caller encodes
// the slice directly, without copying or modifying it. Expiry stays absolute.
func (b *Bouncer) FleetSet() model.FleetCrowdSecSet {
	if d := b.Cache.data.Load(); d != nil && !b.Status().LastSync.IsZero() {
		return model.FleetCrowdSecSet{Version: d.version, Items: d.decisions}
	}
	return model.FleetCrowdSecSet{}
}

// Called only by the managed agent. nil is a health update, [] an explicit
// empty list. Failed updates keep the last complete cache and its deadlines.
func (b *Bouncer) ApplyFleet(state model.FleetCrowdSec, items []model.Decision) error {
	b.lifecycle.Lock()
	defer b.lifecycle.Unlock()
	if b.cancel != nil {
		return errors.New("local CrowdSec poller is active")
	}
	if state.Status == "disabled" {
		if c := b.config.Load(); c != nil && c.Enabled {
			b.config.Store(&model.CrowdSecConfig{})
			_ = b.Cache.Replace(nil)
		}
		b.health.Store(&Health{Status: "disabled"})
		return nil
	}
	fail := func() error {
		err := errors.New("CrowdSec Fleet sync unavailable")
		b.failed(err)
		return err
	}
	if state.Status != "running" && state.Status != "degraded" ||
		state.Status == "running" && (state.Version == "" || state.LastSync.IsZero()) {
		return fail()
	}
	if items != nil {
		if state.Version == "" || state.LastSync.IsZero() || len(items) != state.Count || len(items) > maxDecisions {
			return fail()
		}
		for _, d := range items {
			if d.ID == "" || d.CreatedAt.IsZero() || (d.Type != "ban" && d.Type != "captcha") {
				return fail()
			}
		}
		if err := b.Cache.Replace(items); err != nil {
			return fail()
		}
	}
	b.config.Store(&model.CrowdSecConfig{Enabled: true})
	h := Health{Status: state.Status, LastSync: state.LastSync}
	if state.Status == "degraded" || state.LastSync.IsZero() {
		h.Status = "degraded"
		h.LastError = "CrowdSec Hub LAPI unavailable"
		if h.LastSync.IsZero() {
			h.LastSync = b.Status().LastSync
		}
	}
	b.health.Store(&h)
	return nil
}
