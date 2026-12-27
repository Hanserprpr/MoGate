package proxy

import (
	"errors"
	"fmt"
	"hash/fnv"
	"math"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"mogate/internal/model"
)

type origin struct {
	target *url.URL
	echo   bool
	probe  string
	weight uint64
}

type candidates struct {
	nodes []origin
	total uint64
}

// Requests read a single immutable pool snapshot, including when the last
// healthy node has failed. Probes only rebuild it on health transitions.
type upstreamPool struct {
	strategy string
	check    model.HealthCheckConfig
	all      candidates
	active   atomic.Pointer[candidates]
	next     atomic.Uint64

	mu    sync.Mutex
	stats []model.Upstream
}

func newUpstreamPool(site model.Site) (*upstreamPool, error) {
	if len(site.Upstreams) == 0 {
		return nil, errors.New("upstream required")
	}
	if site.LBStrategy != "round_robin" && site.LBStrategy != "ip_hash" {
		return nil, errors.New("invalid lb_strategy")
	}
	h := site.HealthCheck
	path, err := url.ParseRequestURI(h.Path)
	if err != nil || !strings.HasPrefix(h.Path, "/") || strings.HasPrefix(h.Path, "//") ||
		strings.ContainsAny(h.Path, "#\\") || h.IntervalSec < 1 || h.TimeoutSec < 1 ||
		h.IntervalSec > math.MaxInt32 || h.TimeoutSec > math.MaxInt32 {
		return nil, errors.New("invalid health_check path, interval_sec or timeout_sec")
	}
	p := &upstreamPool{strategy: site.LBStrategy, check: h, stats: slices.Clone(site.Upstreams)}
	for i, u := range site.Upstreams {
		target, err := url.Parse(u.URL)
		if err != nil || target.Hostname() == "" || (target.Scheme != "http" && target.Scheme != "https") || target.User != nil || target.Fragment != "" {
			return nil, fmt.Errorf("invalid HTTP(S) upstream at index %d", i)
		}
		if port := target.Port(); port != "" {
			n, err := strconv.Atoi(port)
			if err != nil || n < 1 || n > 65535 {
				return nil, fmt.Errorf("invalid upstream port at index %d", i)
			}
		}
		if u.Weight < 1 || uint64(u.Weight) > math.MaxUint64-p.all.total {
			return nil, fmt.Errorf("invalid upstream weight at index %d", i)
		}
		echo := strings.TrimSuffix(target.Path, "/") == "/internal/echo" &&
			(net.ParseIP(target.Hostname()).IsLoopback() || strings.EqualFold(target.Hostname(), "localhost"))
		probe := *target
		probe.Path = strings.TrimSuffix(target.Path, "/") + path.Path
		probe.RawPath = strings.TrimSuffix(target.EscapedPath(), "/") + path.EscapedPath()
		probe.RawQuery, probe.ForceQuery = path.RawQuery, path.ForceQuery
		p.all.nodes = append(p.all.nodes, origin{target: target, echo: echo, probe: probe.String(), weight: uint64(u.Weight)})
		p.all.total += uint64(u.Weight)
	}
	p.active.Store(&p.all)
	return p, nil
}

func (p *upstreamPool) pick(ip string) origin {
	active := p.active.Load()
	if len(active.nodes) == 1 {
		return active.nodes[0]
	}
	var index uint64
	if p.strategy == "ip_hash" {
		h := fnv.New64a()
		h.Write([]byte(ip))
		index = h.Sum64()
	} else {
		index = p.next.Add(1) - 1
	}
	index %= active.total
	for _, node := range active.nodes {
		if index < node.weight {
			return node
		}
		index -= node.weight
	}
	panic("inconsistent upstream weights")
}

func (p *upstreamPool) update(i int, latency float64, failure string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	u := &p.stats[i]
	u.LastError, u.LatencyMS = failure, latency
	if u.Healthy == (failure == "") {
		return
	}
	u.Healthy = failure == ""
	active := &candidates{}
	for i, status := range p.stats {
		if status.Healthy {
			node := p.all.nodes[i]
			active.nodes = append(active.nodes, node)
			active.total += node.weight
		}
	}
	if len(active.nodes) == 0 || len(active.nodes) == len(p.all.nodes) {
		active = &p.all
	}
	p.active.Store(active)
}

// Reuse a pool on unrelated configuration changes. This preserves live
// failover state, probe cadence, and the round-robin position.
func (t routingTable) priorRoute(s model.Site) *route {
	v := t[s.ListenPort]
	if v == nil || len(s.Domains) == 0 {
		return nil
	}
	r := v.byName[hostName(strings.TrimSpace(s.Domains[0]))]
	if r == nil || r.site.ID != s.ID || r.site.HealthCheck != s.HealthCheck ||
		r.site.LBStrategy != s.LBStrategy {
		return nil
	}
	return r
}

func (t routingTable) pathPoolFor(s model.Site, rule model.PathRoute) *upstreamPool {
	if r := t.priorRoute(s); r != nil {
		for _, other := range r.paths {
			if rule.Path == other.Path && rule.Exact == other.Exact && slices.Equal(rule.Upstreams, other.Upstreams) {
				return other.pool
			}
		}
	}
	return nil
}

func (t routingTable) poolFor(s model.Site) *upstreamPool {
	r := t.priorRoute(s)
	if r == nil || !slices.Equal(r.site.Upstreams, s.Upstreams) {
		return nil
	}
	return r.pool
}

func (m *Manager) UpstreamStats(s model.Site) []model.Upstream {
	model.NormalizeSite(&s)
	p := m.routes.Load().poolFor(s)
	if p == nil {
		return s.Upstreams
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.stats)
}

// RouteStats returns a detached copy with live health for matching path pools.
func (m *Manager) RouteStats(s model.Site) []model.PathRoute {
	if len(s.Routes) == 0 {
		return nil
	}
	model.NormalizeSite(&s)
	table := m.routes.Load()
	for i, rule := range s.Routes {
		if p := table.pathPoolFor(s, rule); p != nil {
			p.mu.Lock()
			s.Routes[i].Upstreams = slices.Clone(p.stats)
			p.mu.Unlock()
		}
	}
	return s.Routes
}
