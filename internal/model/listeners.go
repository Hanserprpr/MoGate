package model

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Empty preserves the default dual-stack listener for older configurations.
// Explicit wildcards are family-specific and must be bound using tcp4/tcp6.
func (s Site) BindAddresses() []string {
	if len(s.ListenAddresses) == 0 {
		return []string{""}
	}
	return s.ListenAddresses
}

func canonicalAddresses(src []string) []string {
	out := slices.Clone(src)
	for i, raw := range out {
		if ip, err := netip.ParseAddr(raw); err == nil {
			out[i] = ip.String()
		}
	}
	return out
}

func ValidateListenAddresses(addresses []string) error {
	if len(addresses) > 32 {
		return fmt.Errorf("单个站点最多配置 32 个监听地址")
	}
	for i, raw := range addresses {
		ip, err := netip.ParseAddr(raw)
		if err != nil || ip.Zone() != "" || ip.Is4In6() || ip.IsMulticast() || raw == "255.255.255.255" {
			return fmt.Errorf("无效的监听 IP 地址 %q", raw)
		}
		for _, prev := range addresses[:i] {
			if listenAddressesOverlap(prev, raw) {
				return fmt.Errorf("监听地址 %q 和 %q 重复或重叠", prev, raw)
			}
		}
	}
	return nil
}

func listenAddressesOverlap(a, b string) bool {
	if a == "" || b == "" || a == b {
		return true
	}
	x, _ := netip.ParseAddr(a)
	y, _ := netip.ParseAddr(b)
	return x == y || x.BitLen() == y.BitLen() && (x.IsUnspecified() || y.IsUnspecified())
}

// ListenerSet models deployment scope independently of the local sockets.
// It is used by import previews and by the hub before distributing a policy.
type ListenerSet struct {
	owners map[socket]map[string]*bindings
}

type socket struct {
	node    string
	port    int
	udp     bool
	anyNode bool
}
type bindings struct {
	owner, opaque, http, tls, h3 string
	domains                      map[string]string
}
type listener struct {
	port             int
	udp, opaque, tls bool
}

func listeners(s Site) []listener {
	if s.Stream != nil {
		return []listener{{port: s.ListenPort, udp: s.Stream.Protocol == "udp", opaque: true}}
	}
	out := []listener{{port: s.ListenPort, tls: s.TLSEnabled}}
	if s.HTTP3Enabled {
		out = append(out, listener{port: s.ListenPort, udp: true, tls: true})
	}
	if s.Web != nil && s.Web.RedirectPort > 0 {
		out = append(out, listener{port: s.Web.RedirectPort})
	}
	return out
}

func (s listener) keys(node string, adding bool) []socket {
	if node == "" {
		node = "local"
	}
	all := socket{port: s.port, udp: s.udp, anyNode: true}
	exact := socket{node: node, port: s.port, udp: s.udp}
	if adding {
		return []socket{exact, all}
	}
	if node == "*" {
		return []socket{all}
	}
	wildcard := exact
	wildcard.node = "*"
	return []socket{exact, wildcard}
}

func bindingDomain(d string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
}

func (set *ListenerSet) Add(site Site) {
	if site.HasPanelHTTP() {
		set.Add(Site{Name: site.Name, NodeID: site.NodeID, Domains: site.Domains, ListenPort: 80, ListenAddresses: canonicalAddresses(site.Web.PanelHTTP.Addresses)})
	}
	if set.owners == nil {
		set.owners = make(map[socket]map[string]*bindings)
	}
	name := site.Name
	if name == "" {
		name = "未命名"
	}
	for _, l := range listeners(site) {
		for _, key := range l.keys(site.NodeID, true) {
			if set.owners[key] == nil {
				set.owners[key] = make(map[string]*bindings)
			}
			for _, addr := range site.BindAddresses() {
				b := set.owners[key][addr]
				if b == nil {
					b = &bindings{owner: name, domains: map[string]string{}}
					set.owners[key][addr] = b
				}
				switch {
				case l.opaque:
					b.opaque = name
				case l.udp:
					b.h3 = name
				default:
					if l.tls {
						b.tls = name
					} else {
						b.http = name
					}
					for _, d := range site.Domains {
						b.domains[bindingDomain(d)] = name
					}
				}
			}
		}
	}
}

func (set *ListenerSet) Conflict(site Site) string {
	if site.HasPanelHTTP() {
		if msg := set.Conflict(Site{Name: site.Name, NodeID: site.NodeID, Domains: site.Domains, ListenPort: 80, ListenAddresses: canonicalAddresses(site.Web.PanelHTTP.Addresses)}); msg != "" {
			return msg
		}
	}
	for _, l := range listeners(site) {
		for _, key := range l.keys(site.NodeID, false) {
			for _, addr := range site.BindAddresses() {
				for other, b := range set.owners[key] {
					if !listenAddressesOverlap(addr, other) {
						continue
					}
					if addr != other {
						return fmt.Sprintf("端口 %d 的监听范围与站点「%s」重叠，请将通配和指定地址分开配置", l.port, b.owner)
					}
					if conflict := b.conflict(l, site.Domains); conflict != "" {
						return conflict
					}
				}
			}
		}
	}
	return ""
}

func (b *bindings) conflict(l listener, domains []string) string {
	name, subject := b.opaque, "TCP"
	switch {
	case l.udp:
		subject = "UDP"
		if l.opaque && b.h3 != "" {
			name = b.h3
		}
	case b.opaque != "":
	case (l.opaque || l.tls) && b.http != "":
		name = b.http
	case (l.opaque || !l.tls) && b.tls != "":
		name = b.tls
	case !l.opaque:
		for _, d := range domains {
			if n := b.domains[bindingDomain(d)]; n != "" {
				name = n
				subject = "域名 " + d
				break
			}
		}
	}
	if name != "" {
		return fmt.Sprintf("%s 与站点「%s」的监听端口 %d 冲突", subject, name, l.port)
	}
	return ""
}
