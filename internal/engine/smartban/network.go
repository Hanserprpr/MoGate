package smartban

import (
	"net/netip"
	"slices"
	"strings"

	"mogate/internal/model"
)

type networkKey struct {
	site   string
	prefix netip.Prefix
}

func (k key) network() networkKey {
	bits := 64
	if k.addr.Is4() {
		bits = 24
	}
	return networkKey{k.site, netip.PrefixFrom(k.addr, bits).Masked()}
}

type bucket struct{ minute, total, bad int64 }
type network struct {
	dirty              bool
	last, limitedUntil int64
	traffic            [10]bucket
	bans               map[netip.Addr]int64
}

func (g *Guard) observe(k key, now int64, malicious bool) {
	id := k.network()
	n := g.networks[id]
	if n == nil {
		if len(g.networks) >= capacity {
			return
		}
		n = &network{}
		g.networks[id] = n
	}
	n.last = now
	m := now / minute
	b := &n.traffic[m%10]
	if b.minute != m {
		*b = bucket{minute: m}
	}
	b.total++
	if malicious {
		b.bad++
	}
}

func (g *Guard) updateNetwork(k key, b model.SmartBan, now int64) {
	id := k.network()
	n := g.networks[id]
	if n == nil && b.Until > now && b.Changed > now-10*minute && len(g.networks) < capacity {
		n = &network{last: now}
		g.networks[id] = n
	}
	if n == nil {
		return
	}
	if b.Until == 0 {
		delete(n.bans, k.addr)
	} else if b.Changed > now-10*minute {
		if n.bans == nil {
			n.bans = make(map[netip.Addr]int64)
		}
		n.bans[k.addr] = b.Changed
		n.last = now
	}
	// Keep the exact tenth most recent expiry. One large IPv6 prefix can
	// contain many sources, so avoid sorting all addresses per decision.
	if b.Until != 0 && n.limitedUntil > now {
		n.dirty = true
		return
	}
	n.recompute(now)
}
func (n *network) limited(now int64) bool {
	if n.dirty && n.limitedUntil <= now {
		n.recompute(now)
	}
	return n.limitedUntil > now
}
func (n *network) recompute(now int64) {
	n.dirty = false
	var latest [10]int64
	for a, t := range n.bans {
		if t <= now-10*minute {
			delete(n.bans, a)
			continue
		}
		if t > latest[0] {
			latest[0] = t
			slices.Sort(latest[:])
		}
	}
	n.limitedUntil = 0
	if latest[0] > 0 {
		n.limitedUntil = latest[0] + 10*minute
	}
}

func (g *Guard) Networks() []model.SmartNetwork {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now().UnixMilli()
	out := []model.SmartNetwork{}
	for id, n := range g.networks {
		if len(n.bans) < 5 {
			continue
		}
		v := model.SmartNetwork{SiteID: id.site, Prefix: id.prefix.String()}
		for _, at := range n.bans {
			if at > now-10*minute {
				v.Addresses++
			}
		}
		if v.Addresses < 5 {
			continue
		}
		for _, b := range n.traffic {
			if b.minute > now/minute-10 {
				v.Requests += b.total
				v.Malicious += b.bad
			}
		}
		v.Review = v.Eligible()
		out = append(out, v)
	}
	return out
}

// Recurring reports prefixes with at least five distinct banned IPs on
// each of two or more UTC days. It cannot create an enforceable decision.
func Recurring(rows []model.SmartBan) []model.RecurringNetwork {
	type daily map[int64]int
	counts := map[networkKey]daily{}
	for _, b := range rows {
		k, ok := parse(b.SiteID, b.IP)
		if !ok {
			continue
		}
		id := k.network()
		if counts[id] == nil {
			counts[id] = daily{}
		}
		last := int64(-1)
		for _, t := range b.History {
			if d := t / day; d != last {
				counts[id][d]++
				last = d
			}
		}
	}
	out := []model.RecurringNetwork{}
	for id, days := range counts {
		n := 0
		for _, v := range days {
			if v >= 5 {
				n++
			}
		}
		if n >= 2 {
			out = append(out, model.RecurringNetwork{SiteID: id.site, Prefix: id.prefix.String(), Days: n})
		}
	}
	slices.SortFunc(out, func(a, b model.RecurringNetwork) int {
		if a.Days != b.Days {
			return b.Days - a.Days
		}
		return strings.Compare(a.Prefix, b.Prefix)
	})
	return out
}
