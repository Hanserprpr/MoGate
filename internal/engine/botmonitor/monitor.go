// Package botmonitor observes admitted reads. It has no verdict, ban or
// response writer API and must never run as an enforcement stage.
package botmonitor

import (
	"container/list"
	"encoding/json"
	"fmt"
	"hash/maphash"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mogate/internal/model"
)

const (
	shards             = 64
	perShard           = 128
	maxEventsPerSecond = 32
)

var seed = maphash.MakeSeed()

// Policy is immutable and can be replaced without losing unrelated windows.
type Policy struct {
	cfg       model.BotMonitorConfig
	namespace uint64
}

func Compile(site model.Site) *Policy {
	if !site.Enabled || site.Mode == "bypass" || site.Mode == "maintenance" || site.BotMonitor.Mode != "observe" {
		return nil
	}
	cfg := site.BotMonitor
	raw, _ := json.Marshal(cfg)
	return &Policy{cfg, maphash.Comparable(seed, [2]string{site.ID, string(raw)})}
}

type Tracker struct {
	buckets [shards]bucket
	mu      sync.Mutex
	second  int64
	emitted int
}

type bucket struct {
	sync.Mutex
	entries map[uint64]*list.Element
	lru     list.List
}

type actor struct {
	key    uint64
	active atomic.Int64
	window
}

type window struct {
	start, last                                                  time.Time
	gap                                                          time.Duration
	regular, requests, peak, sequence, longest, direction, level int
	number                                                       int64
	family                                                       uint64
	seen                                                         map[uint64]struct{}
	sustained                                                    bool
	signals                                                      int
}

// Sample contains only a sanitized summary when a risk tier was crossed.
type Sample struct {
	actor *actor
	Event *model.AttackEvent
}

func (s Sample) End() {
	if s.actor != nil {
		s.actor.active.Add(-1)
	}
}

func scope(c model.BotMonitorConfig, r *http.Request) string {
	p := r.URL.Path
	if r.Method != http.MethodGet || len(p) > 4096 || strings.HasPrefix(p, "/__mogate_") ||
		r.Header.Get("Upgrade") != "" || r.Header.Get("Range") != "" ||
		r.Header.Get("Next-Router-Prefetch") != "" || r.Header.Get("Next-Router-Segment-Prefetch") != "" ||
		strings.Contains(strings.ToLower(r.Header.Get("Sec-Purpose")+" "+r.Header.Get("Purpose")), "prefetch") {
		return ""
	}
	switch strings.ToLower(path.Ext(p)) {
	case ".css", ".js", ".mjs", ".map", ".webp", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".avif", ".ico", ".woff", ".woff2", ".ttf", ".mp4", ".mp3":
		return ""
	}
	for _, prefix := range c.ExcludePaths {
		if strings.HasPrefix(p, prefix) {
			return ""
		}
	}
	best := ""
	for _, prefix := range c.Prefixes {
		if len(prefix) > len(best) && strings.HasPrefix(p, prefix) {
			best = prefix
		}
	}
	return best
}

func identity(c model.BotMonitorConfig, r *http.Request, ip string) (string, string) {
	switch c.KeyType {
	case "cookie":
		if v, err := r.Cookie(c.KeyName); err == nil && v.Value != "" {
			return "Cookie", v.Value
		}
	case "header":
		if v := r.Header.Get(c.KeyName); v != "" {
			return "请求头", v
		}
	}
	return "IP", ip
}

type resource struct {
	id, family uint64
	number     int64
}

func identify(c model.BotMonitorConfig, r *http.Request) resource {
	p := r.URL.Path
	param := ""
	if c.ResourceParam != "" && len(r.URL.RawQuery) <= 4096 {
		param = r.URL.Query().Get(c.ResourceParam)
	}
	item := resource{id: maphash.Comparable(seed, [2]string{p, param}), number: -1}
	series, raw := p, param
	if raw == "" {
		trimmed := strings.TrimSuffix(p, "/")
		i := strings.LastIndexByte(trimmed, '/') + 1
		series, raw = trimmed[:i], trimmed[i:]
	}
	if n, err := strconv.ParseUint(raw, 10, 62); err == nil {
		item.number = int64(n)
		item.family = maphash.String(seed, series)
	}
	return item
}

func (b *bucket) get(key uint64) *actor {
	if e := b.entries[key]; e != nil {
		b.lru.MoveToFront(e)
		return e.Value.(*actor)
	}
	if b.entries == nil {
		b.entries = make(map[uint64]*list.Element)
	}
	if len(b.entries) >= perShard {
		last := b.lru.Back()
		delete(b.entries, last.Value.(*actor).key)
		b.lru.Remove(last)
	}
	a := &actor{key: key}
	b.entries[key] = b.lru.PushFront(a)
	return a
}

func (t *Tracker) Begin(p *Policy, r *http.Request, ip string) Sample {
	if p == nil {
		return Sample{}
	}
	prefix := scope(p.cfg, r)
	if prefix == "" {
		return Sample{}
	}
	kind, value := identity(p.cfg, r, ip)
	key := maphash.Comparable(seed, struct {
		Namespace           uint64
		Prefix, Kind, Value string
	}{p.namespace, prefix, kind, value})
	item := identify(p.cfg, r)
	b := &t.buckets[key%shards]
	b.Lock()
	a := b.get(key)
	now := time.Now()
	score, level := a.add(p.cfg, item, now, int(a.active.Add(1)))
	if level <= a.level {
		b.Unlock()
		return Sample{actor: a}
	}
	a.level = level
	w := a.window
	distinct := len(w.seen)
	b.Unlock()
	if !t.allowEvent(now) {
		return Sample{actor: a}
	}
	format := "页面"
	if r.Header.Get("RSC") == "1" || strings.Contains(r.Header.Get("Accept"), "text/x-component") {
		format = "RSC"
	} else if strings.HasPrefix(r.URL.Path, "/api/") || strings.Contains(r.Header.Get("Accept"), "json") || strings.HasSuffix(r.URL.Path, ".json") {
		format = "API"
	}
	tier := []string{"", "low", "medium", "high"}[level]
	suffix := ""
	if distinct == 128 {
		suffix = "以上"
	}
	msg := fmt.Sprintf("%s风险 %d/100 · %s · 按%s统计 · %d 秒内 %d 次读取，%d 种资源%s，连续编号 %d，峰值并发 %d · %s",
		[]string{"", "低", "中", "高"}[level], score, format, kind, p.cfg.WindowSec, w.requests, distinct,
		suffix, w.longest, w.peak, describe(w.signals))
	return Sample{actor: a, Event: &model.AttackEvent{
		ID: model.NewID("evt"), Timestamp: now.UTC(), Engine: "botmonitor", AttackType: "Scraping", Action: "observed",
		RuleID: "bot-monitor-" + tier, RuleMsg: msg, MLScore: float64(score) / 100,
		Method: "GET", Host: r.Host, ClientIP: ip, URI: prefix + "*",
	}}
}

// Bound event pressure independently of the number of distinct identities.
func (t *Tracker) allowEvent(now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.second < now.Unix() {
		t.second = now.Unix()
		t.emitted = 0
	}
	if t.emitted >= maxEventsPerSecond {
		return false
	}
	t.emitted++
	return true
}

const (
	volume = 1 << iota
	breadth
	traversal
	parallel
	periodic
	sustained
)

var indicators = []struct {
	bit, points int
	name        string
}{
	{volume, 30, "高频读取"}, {breadth, 35, "跨资源采集"}, {traversal, 45, "连续遍历"},
	{parallel, 25, "并发读取"}, {periodic, 20, "等间隔访问"}, {sustained, 15, "连续窗口异常"},
}

func describe(mask int) string {
	var names []string
	for _, x := range indicators {
		if mask&x.bit != 0 {
			names = append(names, x.name)
		}
	}
	return strings.Join(names, "、")
}

func (w *window) add(c model.BotMonitorConfig, item resource, now time.Time, active int) (int, int) {
	duration := time.Duration(c.WindowSec) * time.Second
	if w.start.IsZero() || now.Sub(w.start) >= duration {
		repeat := w.signals != 0 && now.Sub(w.start) < 2*duration
		*w = window{start: now, number: -1, seen: make(map[uint64]struct{}), sustained: repeat}
	}
	w.requests++
	w.peak = max(w.peak, active)
	if len(w.seen) < 128 {
		w.seen[item.id] = struct{}{}
	}
	gap := now.Sub(w.last)
	if gap >= 80*time.Millisecond && gap <= 5*time.Second && gap >= w.gap-w.gap/10 && gap <= w.gap+w.gap/10 {
		w.regular++
	} else {
		w.regular = 0
		w.gap = gap
	}
	w.last = now
	delta := item.number - w.number
	if item.number >= 0 && w.number >= 0 && item.family == w.family && (delta == 1 || delta == -1) {
		if w.direction == int(delta) {
			w.sequence++
		} else {
			w.direction = int(delta)
			w.sequence = 2
		}
	} else {
		w.direction = 0
		w.sequence = 0
		if item.number >= 0 {
			w.sequence = 1
		}
	}
	w.number, w.family = item.number, item.family
	if w.requests >= c.Requests {
		w.signals |= volume
	}
	if len(w.seen) >= c.Resources {
		w.signals |= breadth
	}
	w.longest = max(w.longest, w.sequence)
	if w.longest >= c.Sequence {
		w.signals |= traversal
	}
	if w.peak >= c.Concurrent {
		w.signals |= parallel
	}
	if w.regular >= 8 && len(w.seen) >= 5 {
		w.signals |= periodic
	}
	if w.sustained && w.signals != 0 {
		w.signals |= sustained
	}
	score := 0
	for _, x := range indicators {
		if w.signals&x.bit != 0 {
			score += x.points
		}
	}
	switch {
	case score >= 70:
		return min(score, 100), 3
	case score >= 40:
		return score, 2
	case score > 0:
		return score, 1
	default:
		return 0, 0
	}
}
