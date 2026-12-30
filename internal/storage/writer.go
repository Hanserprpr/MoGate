package storage

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"time"

	"mogate/internal/engine/geoip"
	"mogate/internal/model"
)

const batchSize = 100

type minute struct {
	start int64
	site  string
}

type counts struct {
	timing                       *model.TimingBucket
	requests, blocked, latencyNS int64
}

func minuteOf(t time.Time) int64 { return t.Truncate(time.Minute).Unix() }

func (s *Store) Record(siteID string, blocked bool, latency time.Duration) {
	s.record(siteID, blocked, latency, nil)
}
func (s *Store) RecordTiming(siteID string, blocked bool, t model.RequestTiming) {
	s.record(siteID, blocked, t.Total, &t)
}
func (s *Store) record(siteID string, blocked bool, latency time.Duration, t *model.RequestTiming) {
	key := minute{minuteOf(time.Now()), siteID}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	c := s.counters[key]
	c.requests++
	if blocked {
		c.blocked++
	}
	c.latencyNS += latency.Nanoseconds()
	if t != nil {
		if c.timing == nil {
			c.timing = &model.TimingBucket{}
		}
		addSample(c.timing, *t)
		recordAI(c.timing, *t, blocked)
	}
	s.counters[key] = c
}

// Keep only the key, canonical event ID and counters across writer batches.
// Full request bodies remain subject to the existing bounded event queue.
type floodKey struct{ nodeID, nodeName, site, ip, engine, rule, action, trap string }
type eventKey struct{ nodeID, nodeName, id string }

func pendingKey(e *model.AttackEvent) eventKey {
	return eventKey{e.NodeID, e.NodeName, e.ID}
}

type flood struct {
	id             string
	first, expires time.Time
	count          int
}

func (s *Store) SetAggregateWindow(seconds int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w := time.Duration(seconds) * time.Second
	if s.aggregateWindow != w {
		s.aggregateWindow = w
		s.floods = make(map[floodKey]*flood)
		if s.pending == nil {
			s.pending = make(map[eventKey]*flood)
		}
	}
}

func (s *Store) expireFloods(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, a := range s.floods {
		if !now.Before(a.expires) {
			delete(s.floods, k)
		}
	}
}

// Enqueue transfers ownership of the event (including Headers) to the writer.
// A false return signals overload or shutdown without stalling the proxy.
func (s *Store) Enqueue(e model.AttackEvent) bool {
	return s.EnqueueLive(&e)
}

// EnqueueLive returns the canonical ID and cumulative count to SSE consumers.
func (s *Store) EnqueueLive(e *model.AttackEvent) bool {
	e.RepeatCount = max(1, e.RepeatCount)
	if e.Country == "" {
		e.Country, _ = geoip.Lookup(e.ClientIP)
	}
	nodeAggregate := e.NodeID != "" && e.ID != ""
	if e.ID == "" {
		e.ID = model.NewID("evt")
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	key := floodKey{e.NodeID, e.NodeName, e.SiteID, e.ClientIP, e.Engine, e.RuleID, e.Action, ""}
	if e.Engine == "trap" {
		// The log must show which entries were hit, and whether each counted
		// toward a ban. The payload is a configured entry, so this stays small.
		key.trap = e.AttackType + " " + e.MatchedPayload
	}
	now := time.Now()
	var agg *flood
	// Nodes have already aggregated these IDs. The SQL upsert takes the
	// maximum cumulative count, including retries and out-of-order batches.
	// Bot observations already represent a window. Do not collapse distinct
	// sessions or prefixes sharing one campus IP into the first summary.
	if !nodeAggregate && e.Engine != "botmonitor" && s.aggregateWindow > 0 && e.ClientIP != "" && !e.SelfTest {
		a := s.floods[key]
		if a != nil && now.Before(a.expires) && e.Timestamp.Sub(a.first).Abs() < s.aggregateWindow {
			// A retry of the canonical event must not inflate the count.
			if a.id == e.ID {
				e.RepeatCount = a.count
				return true
			}
			agg = a
			e.ID = a.id
			e.RepeatCount += a.count
			if s.pending[pendingKey(e)] == a {
				a.count = e.RepeatCount
				return true
			}
		} else if a != nil || len(s.floods) < 8192 {
			agg = &flood{id: e.ID, first: e.Timestamp, expires: now.Add(s.aggregateWindow)}
		}
	}
	select {
	case s.events <- *e:
		if agg != nil {
			agg.count = e.RepeatCount
			s.floods[key] = agg
			s.pending[pendingKey(e)] = agg
		}
		return true
	default:
		return false
	}
}

// Flush is a barrier for callers on the control plane. The data plane never
// waits on it. New producers cannot extend a barrier indefinitely.
func (s *Store) Flush() error {
	reply := make(chan error, 1)
	select {
	case s.flush <- reply:
		return <-reply
	case <-s.stop:
		return sql.ErrConnDone
	}
}

func (s *Store) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		close(s.stop)
		s.mu.Unlock()
		<-s.done
		s.closeErr = errors.Join(s.closeErr, s.db.Close())
	})
	return s.closeErr
}

func (s *Store) runWriter() {
	defer close(s.done)
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	cleanup := time.NewTicker(time.Hour)
	defer cleanup.Stop()
	batch := make([]model.AttackEvent, 0, batchSize)
	commit := func() error {
		if err := s.persist(batch); err != nil {
			return err
		}
		clear(batch)
		batch = batch[:0]
		return nil
	}
	drain := func() error {
		pending := len(s.events)
		for pending > 0 {
			for pending > 0 && len(batch) < batchSize {
				batch = append(batch, <-s.events)
				pending--
			}
			if err := commit(); err != nil {
				return err
			}
		}
		return commit()
	}

	for {
		ch := s.events
		// Keep a failed batch intact until retry. The queue remains bounded
		// even if the database is unavailable for an extended period.
		if len(batch) == batchSize {
			ch = nil
		}
		var err error
		select {
		case event := <-ch:
			batch = append(batch, event)
			if len(batch) == batchSize {
				err = commit()
			}
		case now := <-tick.C:
			s.expireFloods(now)
			err = commit()
		case reply := <-s.flush:
			reply <- drain()
		case <-s.stop:
			s.closeErr = drain()
			return
		case <-cleanup.C:
			err = s.prune(time.Now())
		}
		if err != nil {
			log.Printf("storage background write: %v", err)
		}
	}
}

func (s *Store) persist(batch []model.AttackEvent) error {
	s.mu.Lock()
	// Snapshot under the producer lock. A later hit enqueues a fresh
	// cumulative update. MAX on conflict makes transaction retries idempotent.
	for i := range batch {
		key := pendingKey(&batch[i])
		if a := s.pending[key]; a != nil {
			batch[i].RepeatCount = a.count
			delete(s.pending, key)
		}
	}
	metrics := s.counters
	if len(metrics) > 0 {
		s.counters = make(map[minute]counts)
	} else {
		metrics = nil
	}
	s.mu.Unlock()
	if len(metrics) == 0 && len(batch) == 0 {
		return nil
	}
	if err := s.writeBatch(batch, metrics); err != nil {
		s.mu.Lock()
		for k, c := range metrics {
			current := s.counters[k]
			c.requests += current.requests
			c.blocked += current.blocked
			c.latencyNS += current.latencyNS
			if c.timing == nil {
				c.timing = current.timing
			} else if current.timing != nil {
				mergeTiming(c.timing, current.timing)
			}
			s.counters[k] = c
		}
		s.mu.Unlock()
		return err
	}
	return nil
}

func (s *Store) writeBatch(batch []model.AttackEvent, metrics map[minute]counts) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if len(batch) > 0 {
		stmt, err := tx.Prepare(`INSERT INTO attack_events (` + summaryColumns + `,user_agent,matched_payload,headers,request_body,raw_request)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE
            SET repeat_count=MAX(attack_events.repeat_count,excluded.repeat_count)
            WHERE attack_events.node_id=excluded.node_id AND attack_events.node_name=excluded.node_name`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, e := range batch {
			headers, err := json.Marshal(e.Headers)
			if err != nil {
				return err
			}
			_, err = stmt.Exec(e.ID, e.Timestamp.UnixNano(), e.SiteID, e.SiteName, e.ClientIP, e.Country, e.Method, e.Host, e.URI, e.Engine,
				e.AttackType, e.RuleID, e.RuleMsg, e.MLScore, e.Action, e.StatusCode, e.LatencyMS, e.RepeatCount, e.JA3Hash, e.JA4, e.BotFingerprint,
				e.NodeID, e.NodeName, e.UserAgent, e.MatchedPayload, string(headers), e.RequestBody, e.RawRequest)
			if err != nil {
				return err
			}
		}
	}
	for k, c := range metrics {
		_, err = tx.Exec(`INSERT INTO metric_buckets(minute,site_id,requests,blocked,latency_ns)
           VALUES(?,?,?,?,?) ON CONFLICT(minute,site_id) DO UPDATE SET
           requests=requests+excluded.requests,blocked=blocked+excluded.blocked,latency_ns=latency_ns+excluded.latency_ns`,
			k.start, k.site, c.requests, c.blocked, c.latencyNS)
		if err != nil {
			return err
		}
		if c.timing != nil {
			if err = writeTiming(tx, "", k, c.timing); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func (s *Store) prune(now time.Time) error {
	settings, err := s.Settings()
	if err != nil {
		return err
	}
	_, err = s.db.Exec("DELETE FROM fleet_traffic WHERE minute<?", fleetTrafficCutoff(now, settings.LogRetentionDays))
	if err != nil || settings.LogRetentionDays <= 0 {
		return err
	}
	cutoff := now.AddDate(0, 0, -settings.LogRetentionDays)
	if _, err = s.db.Exec("DELETE FROM attack_events WHERE timestamp<?", cutoff.UnixNano()); err != nil {
		return err
	}
	_, err = s.db.Exec("DELETE FROM metric_buckets WHERE minute<?", minuteOf(cutoff))
	return err
}
