package proxy

import (
	"crypto/rand"
	"errors"
	"fmt"
	"hash/fnv"
	"math"
	"net"
	"net/http"
	"net/url"
	"reflect"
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
	backup bool
	active *atomic.Int64
	token  string
}

type candidates struct {
	nodes   []origin
	total   uint64
	standby []origin
}

// Requests read a single immutable pool snapshot, including when the last
// healthy node has failed. Probes only rebuild it on health transitions.
type upstreamPool struct {
	strategy       string
	cookieName     string
	probeTransport http.RoundTripper
	check          model.HealthCheckConfig
	all            candidates
	active         atomic.Pointer[candidates]
	next           atomic.Uint64

	mu    sync.Mutex
	stats []model.Upstream
}

func newUpstreamPool(site model.Site) (*upstreamPool, error) {
	if len(site.Upstreams) == 0 {
		return nil, errors.New("upstream required")
	}
	if !slices.Contains([]string{"round_robin", "ip_hash", "least_conn", "sticky"}, site.LBStrategy) {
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
	if p.strategy == "sticky" {
		p.cookieName = "__mogate_affinity_" + rand.Text()[:12]
	}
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
		node := origin{target: target, echo: echo, probe: probe.String(), weight: uint64(u.Weight), backup: u.Backup, active: new(atomic.Int64)}
		if p.strategy == "sticky" {
			node.token = rand.Text()
		}
		p.all.nodes = append(p.all.nodes, node)
		p.all.total += uint64(u.Weight)
	}
	p.refresh()
	return p, nil
}

func (p *upstreamPool) pick(ip string) origin {
	active := p.active.Load()
	if len(active.nodes) == 1 {
		return active.nodes[0]
	}
	if p.strategy == "least_conn" {
		best := active.nodes[(p.next.Add(1)-1)%uint64(len(active.nodes))]
		load := float64(best.active.Load()) / float64(best.weight)
		for _, node := range active.nodes {
			if ratio := float64(node.active.Load()) / float64(node.weight); ratio < load {
				best, load = node, ratio
			}
		}
		return best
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
	p.refresh()
}

// Reuse a pool on unrelated configuration changes. This preserves live
// failover state, probe cadence, and the round-robin position.
func (t routingTable) priorRoute(s model.Site) *route {
	v := t[endpoint{s.BindAddresses()[0], s.ListenPort}]
	if v == nil || len(s.Domains) == 0 {
		return nil
	}
	r := v.byName[hostName(strings.TrimSpace(s.Domains[0]))]
	if r == nil || r.site.ID != s.ID || r.site.HealthCheck != s.HealthCheck ||
		r.site.LBStrategy != s.LBStrategy || originTLS(r.site) != originTLS(s) {
		return nil
	}
	return r
}

func (t routingTable) pathPoolFor(s model.Site, rule model.PathRoute) *upstreamPool {
	if r := t.priorRoute(s); r != nil {
		for _, other := range r.paths {
			if rule.Path == other.Path && rule.Exact == other.Exact && rule.Regex == other.Regex && rule.IgnoreCase == other.IgnoreCase && reflect.DeepEqual(rule.When, other.When) && slices.Equal(rule.Upstreams, other.Upstreams) {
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
	if s.Web != nil && s.Web.DefaultProxy != nil {
		p = m.routes.Load().pathPoolFor(s, model.PathRoute{Path: "/", Upstreams: s.Upstreams})
	}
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

// Prefer healthy primary nodes. Only expose standbys on failover or retry.
// If all probes failed, retain the existing fail-open pool behavior.
func (p *upstreamPool) refresh() {
	group := &candidates{}
	for i, node := range p.all.nodes {
		if !p.stats[i].Healthy {
			continue
		}
		if node.backup {
			group.standby = append(group.standby, node)
			continue
		}
		group.nodes = append(group.nodes, node)
		group.total += node.weight
	}
	if len(group.nodes) == 0 {
		if len(group.standby) == 0 {
			group = &p.all
		} else {
			group.nodes, group.standby = group.standby, nil
			for _, node := range group.nodes {
				group.total += node.weight
			}
		}
	}
	p.active.Store(group)
}

func (p *upstreamPool) selectNode(req *http.Request, ip string) origin {
	if p.strategy == "sticky" {
		if c, err := req.Cookie(p.cookieName); err == nil {
			for _, node := range p.active.Load().nodes {
				if c.Value == node.token {
					return node
				}
			}
		}
	}
	return p.pick(ip)
}

func (p *upstreamPool) alternate(tried map[*url.URL]bool) (origin, bool) {
	g := p.active.Load()
	for _, nodes := range [][]origin{g.nodes, g.standby} {
		for _, n := range nodes {
			if !tried[n.target] {
				return n, true
			}
		}
	}
	return origin{}, false
}

func (s *requestState) useNode(pool *upstreamPool, node origin) {
	s.releaseNode()
	s.pool, s.node = pool, node
	if pool.strategy == "least_conn" {
		node.active.Add(1)
	}
	if pool.strategy == "sticky" {
		s.sticky = &http.Cookie{Name: pool.cookieName, Value: node.token, Path: "/", HttpOnly: true, Secure: s.request.TLS != nil, SameSite: http.SameSiteLaxMode}
	}
}

func (s *requestState) releaseNode() {
	if s.pool != nil && s.pool.strategy == "least_conn" {
		s.node.active.Add(-1)
	}
	s.pool = nil
}
