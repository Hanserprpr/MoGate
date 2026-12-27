package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"mogate/internal/model"
)

const trafficPageSize = 512

// Only the traffic worker touches this cursor. Pages are absolute snapshots,
// so an ambiguous acknowledgement can be retried without double counting.
type trafficProgress struct {
	revision               int64
	start, since, before   int64
	beforeSite             string
	full                   bool
	lastFull, lastComplete time.Time
	through                int64
}

func (a *Agent) trafficReports(ctx context.Context) {
	var progress trafficProgress
	var warnings warningLimiter
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.traffic:
			if err := a.exportTraffic(ctx, &progress, time.Now()); err != nil && ctx.Err() == nil {
				warnings.warn(errors.New("traffic report failed; will retry on heartbeat"))
			}
		}
	}
}

func (a *Agent) exportTraffic(ctx context.Context, p *trafficProgress, now time.Time) error {
	rev := a.trafficRevision.Load()
	if rev == 0 || ctx.Err() != nil {
		return nil
	}
	// Backfill on first contact and reconnect. A daily pass also repairs
	// historical counters after a Hub restore. Short retries resume by key.
	minute := now.Truncate(time.Minute).Unix()
	if p.revision != rev || p.before == 0 || (!p.full && now.Sub(p.lastComplete) > 45*time.Second) {
		p.revision, p.start, p.before, p.beforeSite = rev, minute, minute+60, ""
		p.full = now.Sub(p.lastFull) >= 24*time.Hour || now.Sub(p.lastComplete) > 45*time.Second || minute < p.through
		p.since = p.through - 120
		if p.full {
			p.since = minute - 7*24*60*60
		}
	}
	// Bound each wakeup; a very large replay continues at the next heartbeat.
	for range 64 {
		if ctx.Err() != nil || rev != a.trafficRevision.Load() {
			return nil
		}
		rows, err := a.opts.TrafficPage(ctx, p.since, p.before, p.beforeSite, trafficPageSize+1)
		if err != nil {
			return err
		}
		if rev != a.trafficRevision.Load() {
			return nil
		}
		complete := len(rows) <= trafficPageSize
		if !complete {
			rows = rows[:trafficPageSize]
		}
		if err := a.uploadTraffic(ctx, model.FleetTrafficReport{Revision: rev, Complete: complete, Buckets: rows}); err != nil {
			return err
		}
		if complete {
			p.lastComplete = time.Now()
			if p.full {
				p.lastFull = p.lastComplete
			}
			p.through, p.before = p.start, 0
			return nil
		}
		tail := rows[len(rows)-1]
		p.before, p.beforeSite = tail.Minute, tail.SiteID
	}
	return nil
}

func (a *Agent) uploadTraffic(ctx context.Context, report model.FleetTrafficReport) error {
	raw, err := json.Marshal(report)
	if err != nil {
		return err
	}
	if len(raw) > 1<<20 {
		mid := len(report.Buckets) / 2
		if mid == 0 {
			return errors.New("traffic bucket too large")
		}
		if err := a.uploadTraffic(ctx, model.FleetTrafficReport{Revision: report.Revision, Buckets: report.Buckets[:mid]}); err != nil {
			return err
		}
		report.Buckets = report.Buckets[mid:]
		return a.uploadTraffic(ctx, report)
	}
	return send(ctx, a.client, a.opts.Config, "traffic", raw, nil)
}
