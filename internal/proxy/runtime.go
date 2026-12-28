package proxy

import (
	"math"
	"net/url"
	"slices"
	"strings"

	"mogate/internal/model"
)

type RuntimeStatus struct {
	Enabled   bool             `json:"enabled"`
	Listeners []ListenerStatus `json:"listeners"`
	Origins   []OriginStatus   `json:"origins"`
	Limited   bool             `json:"limited"`
}

type ListenerStatus struct {
	Address   string `json:"address"`
	Protocol  string `json:"protocol"`
	Listening bool   `json:"listening"`
}

type OriginStatus struct {
	Path      string `json:"path"`
	URL       string `json:"url"`
	Healthy   *bool  `json:"healthy"`
	LatencyMS int64  `json:"latency_ms"`
	LastError string `json:"last_error"`
}

const runtimeLimit = 128

// RuntimeStatus reads committed sockets and probe results only. Opening the
// console cannot bind a port, issue an upstream request or advance a pool.
func (m *Manager) RuntimeStatus(s model.Site) RuntimeStatus {
	out := RuntimeStatus{Enabled: s.Enabled, Listeners: []ListenerStatus{}, Origins: []OriginStatus{}}
	r := m.runtimeListeners(s, &out)
	if s.Stream != nil {
		out.addTarget("", s.Stream.Target)
		for _, rule := range s.Stream.SNI {
			out.addTarget(rule.Name, rule.Target)
		}
	} else if r != nil {
		// Routes are immutable after publication. Read each live pool under
		// its own lock without delaying socket reloads.
		out.addPool("", r.pool)
		for _, t := range r.paths {
			out.addPool(t.Path, t.pool)
			if t.App != nil {
				out.addTarget(t.Path, t.App.Address)
			}
		}
	}
	return out
}

func (m *Manager) runtimeListeners(s model.Site, out *RuntimeStatus) *route {
	m.mu.Lock()
	defer m.mu.Unlock()
	table := *m.routes.Load()
	var active *route
	for _, host := range s.BindAddresses() {
		if len(out.Listeners)+3 > runtimeLimit {
			out.Limited = true
			break
		}
		key := endpoint{host, s.ListenPort}
		if s.Stream != nil {
			proto := s.Stream.Protocol
			state := ListenerStatus{Address: key.String(), Protocol: proto}
			if sock := m.streams[streamKey{proto, key}]; s.Enabled && sock != nil && !sock.stopped.Load() {
				if rule := sock.rule.Load(); rule != nil && rule.siteID == s.ID {
					state.Listening = true
					if sock.tcp != nil {
						state.Address = sock.tcp.Addr().String()
					} else {
						state.Address = sock.udp.LocalAddr().String()
					}
				}
			}
			out.Listeners = append(out.Listeners, state)
			continue
		}
		// A shared socket alone does not mean this virtual host is active.
		var r *route
		if v := table[key]; s.Enabled && v != nil && len(s.Domains) > 0 && v.tlsEnabled == s.TLSEnabled {
			match := v.byName[hostName(strings.TrimSpace(s.Domains[0]))]
			if match != nil && match.site.ID == s.ID {
				r, active = match, match
			}
		}
		proto := "http"
		if s.TLSEnabled {
			proto = "https"
		}
		out.addHTTP(key, proto, m.listeners[key], r != nil)
		if s.HTTP3Enabled {
			state := ListenerStatus{Address: key.String(), Protocol: "h3"}
			if h := m.http3[key]; r != nil && r.site.HTTP3Enabled && h != nil && !h.stopped.Load() {
				state.Listening = true
				state.Address = h.conn.LocalAddr().String()
			}
			out.Listeners = append(out.Listeners, state)
		}
		if s.Web != nil && s.Web.RedirectPort != 0 {
			key.port = s.Web.RedirectPort
			v := table[key]
			out.addHTTP(key, "http", m.listeners[key], r != nil && v != nil && v.byName[r.site.Domains[0]] == r)
		}
	}
	if s.HasPanelHTTP() {
		for _, host := range s.Web.PanelHTTP.Addresses {
			if len(out.Listeners) >= runtimeLimit {
				out.Limited = true
				break
			}
			key := endpoint{host, 80}
			v := table[key]
			var r *route
			if s.Enabled && v != nil && !v.tlsEnabled && len(s.Domains) > 0 {
				r = v.byName[hostName(s.Domains[0])]
			}
			out.addHTTP(key, "http", m.listeners[key], r != nil && r.site.MergedPlain && r.site.ID == s.ID)
		}
	}
	return active
}

func (out *RuntimeStatus) addHTTP(key endpoint, proto string, l *listener, registered bool) {
	state := ListenerStatus{Address: key.String(), Protocol: proto}
	if registered && l != nil {
		select {
		case <-l.done:
		default:
			state.Listening = true
			state.Address = l.Addr().String()
		}
	}
	out.Listeners = append(out.Listeners, state)
}

func (out *RuntimeStatus) field(s string, n int) string {
	if len(s) > n {
		out.Limited = true
	}
	return strings.ToValidUTF8(clip(s, n), "")
}

func (out *RuntimeStatus) addTarget(path, addr string) {
	if addr == "" {
		return
	}
	if len(out.Origins) >= runtimeLimit {
		out.Limited = true
		return
	}
	if strings.HasPrefix(addr, "unix:") {
		addr = "unix:"
	} else if !validEndpoint(addr) {
		return
	}
	out.Origins = append(out.Origins, OriginStatus{Path: out.field(path, 256), URL: out.field(addr, 256)})
}

func (out *RuntimeStatus) addPool(path string, p *upstreamPool) {
	if p == nil {
		return
	}
	p.mu.Lock()
	n := min(len(p.stats), runtimeLimit-len(out.Origins))
	stats := slices.Clone(p.stats[:n])
	out.Limited = out.Limited || n < len(p.stats)
	p.mu.Unlock()
	for _, u := range stats {
		origin := OriginStatus{Path: out.field(path, 256)}
		if target, err := url.Parse(u.URL); err == nil {
			target.User = nil
			target.RawQuery, target.Fragment, target.ForceQuery = "", "", false
			origin.URL = out.field(target.String(), 512)
		}
		// Pool initialization marks all backends available for routing.
		// Only an actual probe permits presenting that as a health result.
		if p.check.Enabled && (u.LatencyMS > 0 || u.LastError != "") {
			origin.Healthy = &u.Healthy
			origin.LatencyMS = int64(math.Round(u.LatencyMS))
			origin.LastError = out.field(u.LastError, 256)
			if strings.ContainsAny(origin.LastError, "?@\r\n") || secretName.MatchString(origin.LastError) {
				origin.LastError = "健康检查失败，详细信息已隐藏"
			}
		}
		out.Origins = append(out.Origins, origin)
	}
}
