package proxy

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"

	"mogate/internal/model"
)

// The accept socket selects a virtual-host table before TLS or HTTP parsing.
// Never use a request header or a client-supplied address to choose a table.
type endpoint struct {
	host string
	port int
}

func (e endpoint) String() string {
	return net.JoinHostPort(e.host, strconv.Itoa(e.port))
}

func (m *Manager) socketAddress(e endpoint, transport string) (string, string, error) {
	if e.host == "" {
		e.host = m.bindHost
		return transport, e.String(), nil
	}
	ip, err := netip.ParseAddr(e.host)
	if err != nil {
		return "", "", err
	}
	// Development mode must never bind a non-loopback address. Preserve
	// family-specific wildcards, but refuse to silently remap a fixed IP.
	if m.bindHost != "" && !ip.IsLoopback() {
		if !ip.IsUnspecified() {
			return "", "", fmt.Errorf("仅回环监听模式无法绑定 %s", e)
		}
		e.host = m.bindHost
		if ip.Is6() {
			e.host = "::1"
		}
	}
	if ip.Is4() {
		return transport + "4", e.String(), nil
	}
	return transport + "6", e.String(), nil
}

// Check prospective sockets before binding. Wildcard overlap behavior varies
// by platform, so do not rely on bind(2) to reject ambiguous configurations.
func validateSocketSet(routes routingTable, streams map[streamKey]*streamRule) error {
	sockets := make(map[streamKey]bool, len(routes)+len(streams))
	for key, v := range routes {
		sockets[streamKey{"tcp", key}] = true
		if v.h3Enabled {
			sockets[streamKey{"udp", key}] = true
		}
	}
	for key := range streams {
		if sockets[key] {
			return fmt.Errorf("%s %s 与 HTTP 或 HTTP/3 监听冲突", key.protocol, key.endpoint)
		}
		sockets[key] = true
	}
	for key := range sockets {
		if key.host == "" {
			continue
		}
		all, family := key, key
		all.host = ""
		family.host = "0.0.0.0"
		if ip, _ := netip.ParseAddr(key.host); ip.Is6() {
			family.host = "::"
		}
		if sockets[all] || family != key && sockets[family] {
			return fmt.Errorf("%s 监听地址 %s 与通配监听重叠", key.protocol, key.endpoint)
		}
	}
	return nil
}

// LoopbackAddress returns only local test destinations owned by this site.
// A different site may own 127.0.0.1 on the same port and domain.
func (m *Manager) LoopbackAddress(site model.Site, host string) string {
	routes := *m.routes.Load()
	for _, addr := range site.BindAddresses() {
		v := routes[endpoint{addr, site.ListenPort}]
		if v == nil {
			continue
		}
		if r := v.match(host); r == nil || r.site.ID != site.ID {
			continue
		}
		switch addr {
		case "", "0.0.0.0":
			return "127.0.0.1"
		case "::":
			return "::1"
		default:
			if ip, err := netip.ParseAddr(addr); err == nil && ip.IsLoopback() {
				return addr
			}
		}
	}
	return ""
}
