package fleet

import (
	"context"
	"errors"
	"time"

	"mogate/internal/model"
)

// Large lists never block heartbeats, policy application or event uploads.
// A failed or superseded transfer is retried on the next heartbeat.
func (a *Agent) syncCrowdSec(ctx context.Context) {
	var version string
	var warnings warningLimiter
	// Use the same grace period as the Hub's offline threshold. Do not
	// remove decisions when the transport fails.
	stale := time.NewTimer(45 * time.Second)
	defer stale.Stop()
	active := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-stale.C:
			if active {
				_ = a.opts.ApplyCrowdSec(model.FleetCrowdSec{}, nil)
			}
		case state := <-a.crowdSec:
			stale.Reset(45 * time.Second)
			active = state.Status != "disabled"
			var items []model.Decision
			if state.Status != "disabled" && state.Version != "" && version != state.Version {
				var set model.FleetCrowdSecSet
				err := request(ctx, a.client, a.opts.Config, "crowdsec", nil, &set)
				if err != nil || set.Version != state.Version || set.Items == nil {
					if ctx.Err() != nil {
						return
					}
					_ = a.opts.ApplyCrowdSec(model.FleetCrowdSec{}, nil)
					warnings.warn(errors.New("CrowdSec decision download failed or version changed"))
					continue
				}
				items = set.Items
			}
			if err := a.opts.ApplyCrowdSec(state, items); err != nil {
				warnings.warn(err)
				continue
			}
			if state.Status == "disabled" {
				version = ""
			} else if items != nil {
				version = state.Version
			}
		}
	}
}
