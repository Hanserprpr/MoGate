package smartban

import (
	"cmp"
	"slices"

	"mogate/internal/model"
)

const pageSize = 512

func index(b model.SmartBan) string { return b.SiteID + "\x00" + b.IP }

// Page rotates through the bounded history even when there are more bans
// than can fit in one heartbeat. A new scan also repairs missed releases.
func (g *Guard) Page(cursor string, allowed map[string]bool) *model.SmartPage {
	rows := g.Rows()
	rows = slices.DeleteFunc(rows, func(b model.SmartBan) bool {
		return allowed != nil && !allowed[b.SiteID] || index(b) <= cursor
	})
	slices.SortFunc(rows, func(a, b model.SmartBan) int { return cmp.Compare(index(a), index(b)) })
	page := &model.SmartPage{Items: rows}
	if len(rows) > pageSize {
		page.Items = rows[:pageSize]
		page.Cursor = index(rows[pageSize-1])
	}
	return page
}

// Reports from agents represent an occurrence, never an instruction to
// unblock, set a duration or alter the Hub's escalation history.
func (g *Guard) Merge(rows []model.SmartBan, assigned map[string]bool) error {
	g.write.Lock()
	defer g.write.Unlock()
	g.mu.Lock()
	now := g.now().UnixMilli()
	g.sweep(now)
	seen := map[key]bool{}
	var updates []model.SmartBan
	slots := capacity - len(g.records)
	for _, b := range rows[:min(len(rows), pageSize)] {
		k, ok := parse(b.SiteID, b.IP)
		if !ok || b.IP != k.addr.String() || b.Changed <= now-30*day || b.Changed > now+minute || seen[k] {
			continue
		}
		old, exists := g.records[k]
		if !exists && slots <= 0 {
			continue
		}
		if assigned != nil {
			if !assigned[k.site] || b.Until <= 0 || b.Changed <= old.Changed || old.Until > b.Changed {
				continue
			}
			b = escalate(k, old, b.Changed, "节点上报")
		} else {
			// Only the authenticated Hub can send a release or correct an agent's
			// provisional duration. Do not replace a newer local decision.
			if b.Changed < old.Changed || b.Changed == old.Changed && b.Until == old.Until && slices.Equal(old.History, b.History) && old.Reason == b.Reason {
				continue
			}
			if len(b.History) == 0 || len(b.History) > 10 || !slices.IsSorted(b.History) || b.Until < 0 || b.Until > b.Changed+30*day {
				continue
			}
			b.History = slices.Clone(b.History)
		}
		if !exists {
			slots--
		}
		seen[k] = true
		updates = append(updates, b)
	}
	g.mu.Unlock()
	return g.commit(updates)
}
