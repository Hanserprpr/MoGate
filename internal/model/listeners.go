package model

import (
	"fmt"
	"strings"
)

// ListenerSet models deployment scope independently of the local sockets.
// It is used by import previews and by the hub before distributing a policy.
type ListenerSet struct{ owners map[socket]*bindings }

type socket struct {
	node    string
	port    int
	udp     bool
	anyNode bool
}
type bindings struct {
	opaque, http, tls, h3 string
	domains               map[string]string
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
	if set.owners == nil {
		set.owners = make(map[socket]*bindings)
	}
	name := site.Name
	if name == "" {
		name = "未命名"
	}
	for _, l := range listeners(site) {
		for _, key := range l.keys(site.NodeID, true) {
			b := set.owners[key]
			if b == nil {
				b = &bindings{domains: map[string]string{}}
				set.owners[key] = b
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

func (set *ListenerSet) Conflict(site Site) string {
	for _, l := range listeners(site) {
		for _, key := range l.keys(site.NodeID, false) {
			b := set.owners[key]
			if b == nil {
				continue
			}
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
				for _, d := range site.Domains {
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
		}
	}
	return ""
}
