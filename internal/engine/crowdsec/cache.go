package crowdsec

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"mogate/internal/engine/ipfilter"
	"mogate/internal/model"
)

// Publish both indexes as one snapshot. A ban always wins over a captcha,
// even if the captcha's prefix is more specific.
type cacheData struct {
	version        string
	decisions      []model.Decision
	bans, captchas ipfilter.Filter
}

type Cache struct {
	mu   sync.Mutex
	data atomic.Pointer[cacheData]
}

func (c *Cache) Replace(data []model.Decision) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.replace(data)
}

func (c *Cache) replace(data []model.Decision) error {
	now := time.Now().UTC()
	next := &cacheData{version: model.NewID("cs"), decisions: make([]model.Decision, 0, len(data))}
	var bans, captchas []model.IPRule
	for _, d := range data {
		if d.CreatedAt.IsZero() {
			d.CreatedAt = now
		}
		rule := model.IPRule{ID: d.ID, IPCIDR: d.Value, Reason: d.Scenario, ListType: "blacklist"}
		if d.Duration != "" {
			dt, err := time.ParseDuration(d.Duration)
			if err != nil {
				return fmt.Errorf("invalid duration for %q", d.ID)
			}
			end := d.CreatedAt.Add(dt)
			if !end.After(now) {
				continue
			}
			rule.ExpiresAt = &end
		}
		switch d.Type {
		case "ban":
			bans = append(bans, rule)
		case "captcha":
			captchas = append(captchas, rule)
		default:
			continue
		}
		if len(next.decisions) >= maxDecisions {
			return errInvalidStream
		}
		next.decisions = append(next.decisions, d)
	}
	if err := next.bans.Reload(bans); err != nil {
		return err
	}
	if err := next.captchas.Reload(captchas); err != nil {
		return err
	}
	c.data.Store(next)
	return nil
}

func (c *Cache) Decisions() []model.Decision {
	rows, _ := c.Page(0, maxDecisions)
	return rows
}

// Page counts active rows and copies only the requested window.
func (c *Cache) Page(offset, limit int) ([]model.Decision, int) {
	data := c.data.Load()
	if data == nil {
		return []model.Decision{}, 0
	}
	total := 0
	out := make([]model.Decision, 0, min(max(0, limit), len(data.decisions)))
	now := time.Now()
	for _, d := range data.decisions {
		if active(d, now) {
			if total >= offset && len(out) < limit {
				out = append(out, d)
			}
			total++
		}
	}
	return out, total
}

func active(d model.Decision, now time.Time) bool {
	dt, _ := time.ParseDuration(d.Duration)
	return d.Duration == "" || d.CreatedAt.Add(dt).After(now)
}

func (c *Cache) has(id string) bool {
	if data := c.data.Load(); data != nil {
		for _, d := range data.decisions {
			if d.ID == id {
				return active(d, time.Now())
			}
		}
	}
	return false
}

func (c *Cache) Delete(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.has(id) {
		return false
	}
	data := c.data.Load().decisions
	for i, d := range data {
		if d.ID == id {
			return c.replace(append(data[:i:i], data[i+1:]...)) == nil
		}
	}
	return false
}

// Apply one complete response or none of it. Avoid rebuilding the indexes on
// empty polls. Deleted IDs are processed first so replacements win.
func (c *Cache) merge(startup bool, added, deleted []model.Decision) error {
	if !startup && len(added)+len(deleted) == 0 {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if startup {
		return c.replace(added)
	}
	positions := make(map[string]int, len(added))
	var next []model.Decision
	if old := c.data.Load(); old != nil {
		removed := make(map[string]bool, len(deleted))
		for _, d := range deleted {
			removed[d.ID] = true
		}
		next = make([]model.Decision, 0, len(old.decisions)+len(added))
		for _, d := range old.decisions {
			if !removed[d.ID] {
				positions[d.ID] = len(next)
				next = append(next, d)
			}
		}
	}
	for _, d := range added {
		if i, ok := positions[d.ID]; ok {
			next[i] = d
		} else {
			positions[d.ID] = len(next)
			next = append(next, d)
		}
	}
	return c.replace(next)
}
