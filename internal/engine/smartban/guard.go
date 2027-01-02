// Package smartban escalates confirmed HTTP blocks, separately for each site.
// No request or node report can create a permanent rule.
package smartban

import (
	"errors"
	"log"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"mogate/internal/engine/trap"
	"mogate/internal/model"
)

const (
	minute   int64 = 60000
	day            = 1440 * minute
	capacity       = 16384
)

type Store interface {
	SmartBans() ([]model.SmartBan, error)
	SaveSmartBans([]model.SmartBan) error
}
type key struct {
	site string
	addr netip.Addr
}
type hit struct {
	at     int64
	weight int
	retry  submissionID
}
type attempts struct {
	hits       []hit
	rateMinute int64
	rate       int
}

type Guard struct {
	// Only decisions need durable writes. Never hold mu across database I/O.
	write     sync.Mutex
	mu        sync.Mutex
	now       func() time.Time
	db        Store
	records   map[key]model.SmartBan
	pending   map[key]*attempts
	networks  map[networkKey]*network
	nextSweep int64
}

func New() *Guard {
	return &Guard{now: time.Now, records: make(map[key]model.SmartBan), pending: make(map[key]*attempts), networks: make(map[networkKey]*network)}
}

func (g *Guard) Open(db Store) error {
	bans, err := db.SmartBans()
	if err != nil {
		return err
	}
	g.db = db
	for _, b := range bans {
		k, ok := parse(b.SiteID, b.IP)
		if !ok || len(b.History) == 0 {
			return errors.New("invalid stored smart ban")
		}
		g.records[k] = b
		g.updateNetwork(k, b, g.now().UnixMilli())
	}
	return nil
}

func parse(site, ip string) (key, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Zone() != "" || site == "" {
		return key{}, false
	}
	return key{site, a.Unmap()}, true
}

func (g *Guard) sweep(now int64) {
	if now < g.nextSweep {
		return
	}
	g.nextSweep = now + minute
	for k, p := range g.pending {
		if p.hits[len(p.hits)-1].at <= now-5*minute {
			delete(g.pending, k)
		}
	}
	for k, b := range g.records {
		if b.Changed <= now-30*day {
			delete(g.records, k)
		}
	}
	for k, n := range g.networks {
		if n.last <= now-10*minute {
			delete(g.networks, k)
		}
	}
}

func weight(v model.Verdict) int {
	if v.Action != "block" || v.StatusCode >= 500 {
		return 0
	}
	switch v.Engine {
	case "semantic", "coraza":
		switch strings.ToLower(v.AttackType) {
		case "sqli", "nosqli", "rce", "cmdi", "ssti", "xxe", "xss", "lfi", "rfi", "ssrf", "php", "java", "cve", "nodejs", "ldapi":
			return 2
		case "scanner", "scan", "traversal", "evasion", "exposure":
			return 1
		}
	case "vibeguard":
		if v.AttackType == "Exposure" {
			return 1
		}
	case "trap":
		// Two deliberate hits within the window reach the threshold.
		if v.AttackType == trap.Scored {
			return 5
		}
	}
	return 0
}

func recent(history []int64, cutoff int64) []int64 {
	for len(history) > 0 && history[0] <= cutoff {
		history = history[1:]
	}
	return history
}

func escalate(k key, old model.SmartBan, at int64, reason string) model.SmartBan {
	previous := recent(old.History, at-30*day)
	// A manual release can allow more than ten rounds within a month.
	h := append(slices.Clone(previous[max(0, len(previous)-9):]), at)
	duration := 15 * minute
	switch {
	case len(h) >= 10:
		duration = 30 * day
	case len(recent(h, at-7*day)) >= 5:
		duration = 7 * day
	case len(recent(h, at-day)) >= 3:
		duration = day
	case len(recent(h, at-day)) >= 2:
		duration = 120 * minute
	}
	return model.SmartBan{SiteID: k.site, IP: k.addr.String(), History: h, Changed: at, Until: at + duration, Reason: reason}
}

func (g *Guard) Detect(site model.Site, _ *http.Request, ip string, except func(string) bool) model.Verdict {
	v := g.Check(site.ID, ip)
	if v.Action != "" && except != nil && except(v.RuleID) {
		return model.Verdict{}
	}
	return v
}

// Check runs after explicit allow/deny lists. The network limit applies only
// to sources with a prior scored block, never to an entire shared prefix.
func (g *Guard) Check(site, ip string) model.Verdict {
	k, ok := parse(site, ip)
	if !ok {
		return model.Verdict{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now().UnixMilli()
	g.sweep(now)
	if g.records[k].Until > now {
		return model.Verdict{Engine: "smartban", RuleID: "smart-ip", AttackType: "IP", RuleMsg: "智能封禁生效中", Action: "block", StatusCode: 403}
	}
	if p := g.pending[k]; p != nil && p.hits[len(p.hits)-1].at > now-5*minute {
		if n := g.networks[k.network()]; n != nil && n.limited(now) {
			if p.rateMinute != now/minute {
				p.rateMinute = now / minute
				p.rate = 0
			}
			p.rate++
			if p.rate > 10 {
				return model.Verdict{Engine: "smartban", RuleID: "smart-network-limit", AttackType: "CC", RuleMsg: "可疑网段内重复试探限速", Action: "block", StatusCode: 429}
			}
		}
	}
	return model.Verdict{}
}

func (g *Guard) Record(site, ip string, v model.Verdict) {
	g.RecordRequest(site, ip, v, nil)
}

func (g *Guard) RecordRequest(site, ip string, v model.Verdict, r *http.Request) {
	k, ok := parse(site, ip)
	if !ok || v.Engine == "smartban" || v.Action == "allow" {
		return
	}
	w := weight(v)
	var retry submissionID
	if w > 0 {
		retry = submission(r, v)
	}
	g.mu.Lock()
	now := g.now().UnixMilli()
	g.sweep(now)
	if g.records[k].Until > now {
		g.mu.Unlock()
		return
	}
	if w == 0 {
		g.observe(k, now, false)
		g.mu.Unlock()
		return
	}
	p := g.pending[k]
	if p == nil {
		if len(g.pending) >= capacity {
			g.observe(k, now, true)
			g.mu.Unlock()
			return
		}
		p = &attempts{}
		g.pending[k] = p
	}
	for len(p.hits) > 0 && p.hits[0].at <= now-5*minute {
		p.hits = p.hits[1:]
	}
	sum := w
	for _, h := range p.hits {
		if retry != (submissionID{}) && retry == h.retry {
			// Retries are still blocked and logged. Don't refresh the
			// first hit or inflate the network's scored-request count.
			g.observe(k, now, false)
			g.mu.Unlock()
			return
		}
		sum += h.weight
	}
	g.observe(k, now, true)
	p.hits = append(p.hits, hit{at: now, weight: w, retry: retry})
	if sum < 10 {
		g.mu.Unlock()
		return
	}
	delete(g.pending, k)
	g.mu.Unlock()

	g.write.Lock()
	defer g.write.Unlock()
	g.mu.Lock()
	old, exists := g.records[k]
	full := !exists && len(g.records) >= capacity
	g.mu.Unlock()
	if full || old.Until > now || old.Changed >= now {
		return
	}
	b := escalate(k, old, now, v.AttackType)
	if err := g.commit([]model.SmartBan{b}); err != nil {
		log.Printf("smartban: save decision: %v", err)
	}
}

// Caller serializes decisions with write. Publish only after durable storage.
func (g *Guard) commit(rows []model.SmartBan) error {
	if len(rows) == 0 {
		return nil
	}
	if g.db != nil {
		if err := g.db.SaveSmartBans(rows); err != nil {
			return err
		}
	}
	g.publish(rows)
	return nil
}

func (g *Guard) publish(rows []model.SmartBan) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now().UnixMilli()
	for _, b := range rows {
		k, _ := parse(b.SiteID, b.IP)
		g.records[k] = b
		delete(g.pending, k)
		g.updateNetwork(k, b, now)
	}
}

var ErrStale = errors.New("封禁记录已变化，请刷新后重试")

func (g *Guard) Release(site, ip string, changed int64) (model.SmartBan, error) {
	return g.finish(site, ip, changed, nil)
}

// Promote retires the temporary decision in the same transaction that
// creates the administrator's rule. A stale approval cannot race a release.
func (g *Guard) Promote(site, ip string, changed int64, save func(model.SmartBan) error) error {
	_, err := g.finish(site, ip, changed, save)
	return err
}

func (g *Guard) finish(site, ip string, changed int64, save func(model.SmartBan) error) (model.SmartBan, error) {
	g.write.Lock()
	defer g.write.Unlock()
	k, _ := parse(site, ip)
	g.mu.Lock()
	b := g.records[k]
	now := g.now().UnixMilli()
	g.mu.Unlock()
	if b.Changed != changed || b.Until <= now {
		return b, ErrStale
	}
	b.Until = 0
	b.Changed = max(now, changed+1)
	if save != nil {
		if len(recent(b.History, now-30*day)) < 10 {
			return b, ErrStale
		}
		if err := save(b); err != nil {
			return b, err
		}
		g.publish([]model.SmartBan{b})
		return b, nil
	}
	return b, g.commit([]model.SmartBan{b})
}

func (g *Guard) Rows() []model.SmartBan {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now().UnixMilli()
	g.sweep(now)
	out := make([]model.SmartBan, 0, len(g.records))
	for _, b := range g.records {
		b.History = slices.Clone(recent(b.History, now-30*day))
		if len(b.History) > 0 {
			out = append(out, b)
		}
	}
	return out
}
