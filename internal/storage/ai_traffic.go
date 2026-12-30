package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"sort"
	"time"

	"mogate/internal/model"
)

func addAI(t *model.TimingBucket, key string, delta model.AICounts) {
	if t.AI == nil {
		t.AI = make(map[string]model.AICounts)
	}
	n := t.AI[key]
	n.Add(delta)
	t.AI[key] = n
}

func recordAI(t *model.TimingBucket, s model.RequestTiming, blocked bool) {
	t.AIObserved++
	channel, ok := model.AIChannels[s.AI.Channel]
	if !ok {
		return
	}
	n := model.AICounts{Requests: 1}
	if channel.Kind == "referral" {
		if blocked || s.Status != 200 {
			return
		}
		if s.AI.Tagged {
			n.Tagged = 1
		}
	} else {
		if s.AI.Verified {
			n.Verified = 1
		}
		if blocked {
			n.Blocked = 1
		} else if s.Status >= 200 && s.Status < 300 || s.Status == 304 {
			n.Success = 1
		}
	}
	addAI(t, s.AI.Channel, n)
}

func validAI(t *model.TimingBucket, measured, blocked int64) bool {
	left := t.AIObserved
	if left < 0 || left > measured {
		return false
	}
	for k, n := range t.AI {
		c, ok := model.AIChannels[k]
		if !ok || n.Requests <= 0 || n.Requests > left || n.Verified < 0 || n.Verified > n.Requests ||
			n.Blocked < 0 || n.Blocked > blocked || n.Blocked > n.Requests ||
			n.Success < 0 || n.Success > n.Requests-n.Blocked || n.Tagged < 0 || n.Tagged > n.Requests {
			return false
		}
		if c.Kind == "referral" {
			if n.Success != 0 || n.Blocked != 0 || n.Verified != 0 {
				return false
			}
		} else if n.Tagged != 0 {
			return false
		}
		left -= n.Requests
		blocked -= n.Blocked
	}
	return true
}

type AIItem struct {
	SiteID   string `json:"site_id"`
	Platform string `json:"platform"`
	Bot      string `json:"bot,omitempty"`
	Kind     string `json:"kind"`
	model.AICounts
}
type AISite struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Node     string     `json:"-"`
	Missing  bool       `json:"missing"`
	Requests int64      `json:"requests"`
	Observed int64      `json:"observed"`
	First    *time.Time `json:"first"`
	Last     *time.Time `json:"last"`
}
type AIReport struct {
	Start     time.Time `json:"start"`
	End       time.Time `json:"end"`
	Sites     []*AISite `json:"sites"`
	Items     []AIItem  `json:"items"`
	Platforms []string  `json:"platforms"`
}

// Return bounded per-site, per-channel totals. Only include currently
// assigned HTTP sites. Keep the last received history of offline nodes,
// explicitly marked incomplete, rather than dropping it from the window.
func (s *Store) AITraffic(ctx context.Context, span time.Duration, site, platform string) (AIReport, error) {
	now := time.Now().UTC()
	out := AIReport{Start: now.Truncate(time.Minute).Add(-span + time.Minute), End: now, Sites: []*AISite{}, Items: []AIItem{}}
	scope, err := s.trafficScope("", now)
	if err != nil {
		return out, err
	}
	sites, err := queryRows(s, `SELECT id,coalesce(json_extract(data,'$.name'),id),coalesce(json_extract(data,'$.node_id'),'')
 FROM sites WHERE json_extract(data,'$.stream') IS NULL AND (?1='' OR id=?1) ORDER BY 2,id`,
		func(rows *sql.Rows, v *AISite) error { return rows.Scan(&v.ID, &v.Name, &v.Node) }, site)
	if err != nil {
		return out, err
	}
	byID := map[string]*AISite{}
	for i := range sites {
		v := &sites[i]
		if v.Node == "*" {
			v.Missing = scope.missing > 0
		} else if v.Node != "" && v.Node != "local" {
			v.Missing = !scope.ready[v.Node]
		}
		byID[v.ID] = v
		out.Sites = append(out.Sites, v)
	}
	if site != "" && byID[site] == nil {
		return out, ErrNotFound
	}
	platforms := map[string]bool{}
	for _, c := range model.AIChannels {
		platforms[c.Platform] = true
	}
	for p := range platforms {
		out.Platforms = append(out.Platforms, p)
	}
	sort.Strings(out.Platforms)
	if platform != "" && !platforms[platform] {
		return out, ErrNotFound
	}
	rows, err := s.db.QueryContext(ctx, `
 SELECT '',m.site_id,m.minute,m.requests,t.data FROM metric_buckets m
 LEFT JOIN request_timing t ON t.node_id='' AND t.site_id=m.site_id AND t.minute=m.minute
 WHERE m.minute BETWEEN ?1 AND ?2 AND (?3='' OR m.site_id=?3)
 UNION ALL
 SELECT f.node_id,f.site_id,f.minute,f.requests,t.data FROM fleet_traffic f
 LEFT JOIN request_timing t USING(node_id,minute,site_id)
 WHERE f.minute BETWEEN ?1 AND ?2 AND (?3='' OR f.site_id=?3)`, out.Start.Unix(), minuteOf(now), site)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	type pair struct{ site, key string }
	totals := map[pair]model.AICounts{}
	for rows.Next() {
		var node, id string
		var minute, requests int64
		var raw []byte
		if err := rows.Scan(&node, &id, &minute, &requests, &raw); err != nil {
			return out, err
		}
		v := byID[id]
		if v == nil || (v.Node != "*" && v.Node != node && !(node == "" && v.Node == "local")) {
			continue
		}
		v.Requests += requests
		if raw == nil {
			continue
		}
		var t struct {
			Observed int64                     `json:"ai_observed"`
			AI       map[string]model.AICounts `json:"ai"`
		}
		if err := json.Unmarshal(raw, &t); err != nil {
			return out, err
		}
		if t.Observed == 0 {
			continue
		}
		v.Observed += t.Observed
		at := time.Unix(minute, 0).UTC()
		if v.First == nil || at.Before(*v.First) {
			v.First = &at
		}
		if v.Last == nil || at.After(*v.Last) {
			v.Last = &at
		}
		for k, n := range t.AI {
			c, ok := model.AIChannels[k]
			if !ok || platform != "" && platform != c.Platform {
				continue
			}
			idx := pair{id, k}
			acc := totals[idx]
			acc.Add(n)
			totals[idx] = acc
		}
	}
	for k, n := range totals {
		c := model.AIChannels[k.key]
		out.Items = append(out.Items, AIItem{k.site, c.Platform, c.Name, c.Kind, n})
	}
	sort.Slice(out.Items, func(i, j int) bool {
		a, b := out.Items[i], out.Items[j]
		if a.Requests != b.Requests {
			return a.Requests > b.Requests
		}
		if a.SiteID != b.SiteID {
			return a.SiteID < b.SiteID
		}
		if a.Platform != b.Platform {
			return a.Platform < b.Platform
		}
		return a.Bot < b.Bot
	})
	return out, rows.Err()
}
