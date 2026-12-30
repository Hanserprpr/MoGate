package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mogate/internal/model"
)

const maxRuntimeQueries = 8

type AgentOptions struct {
	Config             model.FleetAgentConfig
	Version            string
	EngineVersion      string
	HeartbeatInterval  time.Duration
	EventFlushInterval time.Duration
	Metrics            func() (cpu, rssMB, qps, blockedPS float64, activeSites int, dlp model.DLPStats)
	SmartPage          func(string, map[string]bool) *model.SmartPage
	SmartNetworks      func() []model.SmartNetwork
	MergeSmart         func([]model.SmartBan, map[string]bool) error
	DynamicBans        func() []model.FleetBan
	ApplyCrowdSec      func(model.FleetCrowdSec, []model.Decision) error
	ApplyGlobalBans    func([]model.FleetBan) error
	ApplySnapshot      func(model.FleetSnapshot) error
	Observations       func() *model.FleetObservations
	RoomReport         func() *model.FleetRoomReport
	RoomChanges        <-chan struct{}
	ApplyRoomClears    func([]model.FleetRoomClear) []model.FleetRoomAck
	RuntimeReport      func(context.Context, model.FleetRuntimeQuery) (any, error)
	TrafficPage        func(ctx context.Context, since, before int64, beforeSite string, limit int) ([]model.FleetTrafficBucket, error)
}

type Agent struct {
	opts            AgentOptions
	client          *http.Client
	stream          streamClient
	bans            chan struct{}
	crowdSec        chan model.FleetCrowdSec
	events          chan model.AttackEvent
	queries         chan model.FleetRuntimeQuery
	traffic         chan struct{}
	trafficRevision atomic.Int64

	once   sync.Once
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// Only the heartbeat goroutine owns the acknowledged Hub state.
	appliedRevision   int64
	lastError         string
	knownBansHash     string
	smartOut, smartIn string
	retrySnapshot     bool
	roomAcks          []model.FleetRoomAck
	trafficScheduled  time.Time
	trafficPolicy     int64
}

func NewAgent(opts AgentOptions) (*Agent, error) {
	if opts.Config.NodeID == "" || opts.Config.NodeToken == "" {
		return nil, errors.New("missing fleet node credentials")
	}
	client, err := NewHTTPClient(opts.Config.HubURL, opts.Config.HubCertPin)
	if err != nil {
		return nil, err
	}
	if opts.HeartbeatInterval <= 0 {
		opts.HeartbeatInterval = 10 * time.Second
	}
	if opts.EventFlushInterval <= 0 {
		opts.EventFlushInterval = 3 * time.Second
	}
	a := &Agent{opts: opts, client: client, bans: make(chan struct{}, 1), events: make(chan model.AttackEvent, 512)}
	a.stream.init(client, opts.Config)
	if opts.ApplyCrowdSec != nil {
		a.crowdSec = make(chan model.FleetCrowdSec, 1)
	}
	if opts.TrafficPage != nil {
		a.traffic = make(chan struct{}, 1)
	}
	if opts.RuntimeReport != nil {
		a.queries = make(chan model.FleetRuntimeQuery, maxRuntimeQueries)
	}
	return a, nil
}

// Start starts each worker once. Close prevents subsequent starts.
func (a *Agent) Start(parent context.Context) {
	a.once.Do(func() {
		ctx, cancel := context.WithCancel(parent)
		a.cancel = cancel
		if a.stream.enabled != nil {
			a.wg.Go(func() { a.stream.run(ctx) })
		}
		a.wg.Go(func() { a.heartbeats(ctx) })
		a.wg.Go(func() { a.flushEvents(ctx) })
		if a.crowdSec != nil {
			a.wg.Go(func() { a.syncCrowdSec(ctx) })
		}
		if a.traffic != nil {
			a.wg.Go(func() { a.trafficReports(ctx) })
		}
		if a.queries != nil {
			a.wg.Go(func() { a.runtimeReports(ctx) })
		}
	})
}

func (a *Agent) Close() {
	a.once.Do(func() {})
	if a.cancel != nil {
		a.cancel()
	}
	a.wg.Wait()
	a.client.CloseIdleConnections()
}

func (a *Agent) NotifyBan() {
	select {
	case a.bans <- struct{}{}:
	default:
	}
}

func (a *Agent) EnqueueEvent(e model.AttackEvent) {
	if e.SelfTest {
		return
	}
	e.NodeID, e.NodeName = a.opts.Config.NodeID, a.opts.Config.NodeName
	e.Headers = maps.Clone(e.Headers)
	select {
	case a.events <- e:
	default: // Drop the newest event; the proxy never waits for the Hub.
	}
}

// Each worker independently rate limits its own diagnostics.
type warningLimiter struct{ last time.Time }

func (l *warningLimiter) warn(err error) {
	if time.Since(l.last) >= time.Minute {
		l.last = time.Now()
		log.Printf("fleet: %s", boundedError(err))
	}
}

func boundedError(err error) string {
	s := err.Error()
	return strings.ToValidUTF8(s[:min(len(s), 256)], "")
}

func (a *Agent) heartbeats(ctx context.Context) {
	var warnings warningLimiter
	var last, lastReport time.Time
	changes := a.opts.RoomChanges
	dirty := false
	due := time.Now()
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	notify, wake := a.bans, a.stream.wake
	for ctx.Err() == nil {
		now := time.Now()
		if !due.After(now) {
			notify, wake = a.bans, a.stream.wake
			// Keep a single writer for all heartbeat state and snapshots.
			// Notifications during an exchange remain queued for the next one.
			select {
			case <-notify:
			default:
			}
			select {
			case <-wake:
			default:
			}
			last = now
			before := a.appliedRevision
			if err := a.heartbeat(ctx); err != nil && ctx.Err() == nil {
				warnings.warn(err)
			}
			delay := a.opts.HeartbeatInterval
			if len(a.roomAcks) > 0 {
				delay = min(delay, time.Second)
			}
			if a.stream.active.Load() != nil && (before != a.appliedRevision || len(a.roomAcks) > 0) {
				delay = min(delay, streamWakeInterval)
			}
			due = time.Now().Add(delay)
			continue
		}
		delay := time.Until(due)
		var changed <-chan struct{}
		if ws := a.stream.active.Load(); ws != nil && now.UnixNano() < ws.watchUntil.Load() {
			nextReport := lastReport.Add(time.Second)
			if dirty {
				nextReport = lastReport.Add(250 * time.Millisecond)
			} else {
				changed = changes
			}
			if !nextReport.After(now) {
				select {
				case <-changes: // Include changes queued before the lease began.
				default:
				}
				dirty = false
				a.sendWatchedRooms(ws)
				lastReport = now
				continue
			}
			delay = min(delay, time.Until(nextReport))
		} else {
			lastReport, dirty = time.Time{}, false
		}
		timer.Reset(delay)
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-a.stream.watch:
			// Re-evaluate the lease without postponing the normal heartbeat.
		case _, ok := <-changed:
			if !ok {
				changes = nil
			}
			dirty = ok
		case <-wake:
			if next := last.Add(streamWakeInterval); next.Before(due) {
				due = next
			}
			wake = nil
		case <-notify:
			if next := last.Add(time.Second); next.Before(due) {
				due = next
			}
			notify = nil
		}
	}
}

func (a *Agent) heartbeat(ctx context.Context) error {
	req := model.FleetHeartbeatRequest{
		RuntimeCapable: a.queries != nil, CollectionsCapable: a.queries != nil,
		Version: a.opts.Version, EngineVersion: a.opts.EngineVersion, OSArch: osArch,
		AppliedRevision: a.appliedRevision, LastError: a.lastError, KnownBansHash: a.knownBansHash,
	}
	if a.opts.Metrics != nil {
		req.CPUPercent, req.MemoryRSSMB, req.QPS, req.BlockedPS, req.ActiveSites, req.DLPStats = a.opts.Metrics()
	}
	if a.opts.DynamicBans != nil {
		req.DynamicBans = a.opts.DynamicBans()
	}
	var next string
	if a.opts.SmartPage != nil {
		req.Smart = a.opts.SmartPage(a.smartOut, nil)
		next, req.Smart.Cursor = req.Smart.Cursor, a.smartIn
		if a.opts.SmartNetworks != nil {
			nets := a.opts.SmartNetworks()
			req.Smart.Networks = nets[:min(512, len(nets))]
		}
	}
	if a.opts.RoomReport != nil && a.opts.ApplyRoomClears != nil {
		req.Rooms, req.RoomAcks = a.opts.RoomReport(), a.roomAcks
	}
	if a.opts.Observations != nil && req.AppliedRevision > 0 {
		req.Observations = a.opts.Observations()
	}
	raw, err := json.Marshal(req)
	if len(raw) > 1<<20 && req.Observations != nil {
		req.Observations = &model.FleetObservations{}
		raw, err = json.Marshal(req)
	}
	if err != nil {
		return err
	}
	// A large set of bans can already be near the Hub's 1 MiB limit.
	// Drop the optional sample as a unit, never a subset of sites.
	if len(raw) > 1<<20 && req.Rooms != nil {
		req.Rooms = &model.FleetRoomReport{}
		raw, err = json.Marshal(req)
		if err != nil {
			return err
		}
	}
	resp, err := a.sendHeartbeat(ctx, raw)
	if err != nil {
		return err
	}
	a.roomAcks = nil
	if a.crowdSec != nil && resp.CrowdSec != nil {
		// Single producer. Coalesce hints while a previous download is running.
		select {
		case <-a.crowdSec:
		default:
		}
		a.crowdSec <- *resp.CrowdSec
	}

	// A bad ban list must not prevent a policy update, or vice versa.
	var banErr, syncErr error
	if resp.GlobalBansChanged && a.opts.ApplyGlobalBans != nil {
		if err := a.opts.ApplyGlobalBans(resp.GlobalBans); err != nil {
			banErr = fmt.Errorf("apply global bans: %w", err)
		} else {
			a.knownBansHash = resp.BansHash
		}
	}
	if resp.Smart != nil && a.opts.MergeSmart != nil {
		if err := a.opts.MergeSmart(resp.Smart.Items, nil); err != nil {
			banErr = errors.Join(banErr, err)
		} else {
			a.smartOut, a.smartIn = next, resp.Smart.Cursor
		}
	}
	syncNeeded := resp.SyncRequired || resp.DesiredRevision != a.appliedRevision || a.retrySnapshot
	if !resp.TrafficEnabled || syncNeeded {
		a.trafficRevision.Store(0)
	}
	if syncNeeded {
		syncErr = a.syncSnapshot(ctx)
		// A forced sync may have failed even when the revision was unchanged.
		a.retrySnapshot = syncErr != nil
	}
	if a.traffic != nil && resp.TrafficEnabled && syncErr == nil && a.appliedRevision > 0 && a.appliedRevision == resp.DesiredRevision {
		a.scheduleTraffic(time.Now())
	}
	// Sample the active configuration after the sync attempt, including
	// the previous configuration when the new listeners could not bind.
	if a.queries != nil {
		a.enqueueRuntime(resp.RuntimeQueries)
	}
	if len(resp.RoomClears) != 0 && req.Rooms != nil && !syncNeeded {
		a.roomAcks = a.opts.ApplyRoomClears(resp.RoomClears[:min(len(resp.RoomClears), 8)])
	}
	err = errors.Join(syncErr, banErr)
	a.lastError = ""
	if err != nil {
		a.lastError = boundedError(err)
	}
	return err
}

// Interactive heartbeats must not re-run historical traffic uploads on
// every wake. A newly applied policy always gets its first sample promptly.
func (a *Agent) scheduleTraffic(now time.Time) {
	a.trafficRevision.Store(a.appliedRevision)
	if a.trafficPolicy == a.appliedRevision && now.Sub(a.trafficScheduled) < a.opts.HeartbeatInterval {
		return
	}
	a.trafficScheduled, a.trafficPolicy = now, a.appliedRevision
	select {
	case a.traffic <- struct{}{}:
	default: // A single pending wakeup reads the latest revision.
	}
}

// An unavailable monitor must never block policy application or event delivery.
func (a *Agent) enqueueRuntime(queries []model.FleetRuntimeQuery) {
	for _, q := range queries[:min(len(queries), maxRuntimeQueries)] {
		if q.ID == "" || (q.SiteID == "" && q.Collection != model.RuntimeDecisions) || len(q.ID) > 512 || len(q.SiteID) > 512 || len(q.Keyword) > 512 {
			continue
		}
		select {
		case a.queries <- q:
		default:
			return // The Hub can ask again on the next heartbeat.
		}
	}
}

func (a *Agent) runtimeReports(ctx context.Context) {
	var warnings warningLimiter
	for {
		select {
		case <-ctx.Done():
			return
		case q := <-a.queries:
			if ctx.Err() != nil {
				return
			}
			if !a.uploadRuntime(ctx, q) && ctx.Err() == nil {
				// The report and callback errors may contain private log data.
				warnings.warn(errors.New("runtime report unavailable or upload failed"))
			}
		}
	}
}

func (a *Agent) uploadRuntime(ctx context.Context, q model.FleetRuntimeQuery) bool {
	data, err := a.opts.RuntimeReport(ctx, q)
	if err != nil || data == nil {
		return false
	}
	raw, err := json.Marshal(data)
	if err != nil || len(raw) > 1<<20 {
		return false
	}
	return send(ctx, a.client, a.opts.Config, "runtime", raw, nil) == nil
}

func (a *Agent) syncSnapshot(ctx context.Context) error {
	var snap model.FleetSnapshot
	if err := request(ctx, a.client, a.opts.Config, "snapshot", nil, &snap); err != nil {
		return err
	}
	digest, err := SnapshotDigest(snap)
	if err != nil {
		return err
	}
	if digest != snap.SHA256 {
		return errors.New("fleet snapshot SHA-256 mismatch")
	}
	if snap.NodeID != "" && snap.NodeID != a.opts.Config.NodeID {
		return errors.New("fleet snapshot node ID mismatch")
	}
	if a.opts.ApplySnapshot == nil {
		return errors.New("missing fleet snapshot handler")
	}
	if err := a.opts.ApplySnapshot(snap); err != nil {
		return fmt.Errorf("apply fleet snapshot: %w", err)
	}
	a.appliedRevision = snap.Revision
	return nil
}

func (a *Agent) flushEvents(ctx context.Context) {
	const batchSize = 50
	ticker := time.NewTicker(a.opts.EventFlushInterval)
	defer ticker.Stop()
	var warnings warningLimiter
	batch := make([]model.AttackEvent, 0, batchSize)
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-a.events:
			batch = append(batch, e)
			if len(batch) < batchSize {
				continue
			}
		case <-ticker.C:
			if len(batch) == 0 {
				continue
			}
		}
		err := a.uploadEvents(ctx, batch)
		if err != nil && ctx.Err() == nil {
			warnings.warn(err)
		}
		clear(batch)
		batch = batch[:0]
	}
}

func (a *Agent) uploadEvents(ctx context.Context, events []model.AttackEvent) error {
	raw, err := json.Marshal(model.FleetEventsRequest{Events: events})
	if err != nil {
		return err
	}
	// The Hub caps request bodies at 1 MiB. Captured request bodies and JSON
	// escaping can exceed that limit well before the 50-event count limit.
	if len(raw) > 1<<20 {
		mid := len(events) / 2
		if mid == 0 {
			return errors.New("fleet event exceeds Hub request limit")
		}
		if err := a.uploadEvents(ctx, events[:mid]); err != nil {
			return err
		}
		return a.uploadEvents(ctx, events[mid:])
	}
	return send(ctx, a.client, a.opts.Config, "events", raw, nil)
}
