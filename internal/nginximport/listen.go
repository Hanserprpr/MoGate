package nginximport

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"mogate/internal/model"
)

// Nginx's port-only listen is an IPv4 wildcard. Keep it distinct from
// [::]:port (IPv6-only) and never resolve a host name while importing.
func listenAddress(d directive) (string, int, error) {
	raw := d.arg(0)
	host, value, err := net.SplitHostPort(raw)
	if err != nil {
		if listenPort(raw) != 0 {
			host, value = "0.0.0.0", raw
		} else {
			host, value = raw, "80"
			if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
				host = raw[1 : len(raw)-1]
			} else if strings.Contains(raw, ":") {
				return "", 0, fmt.Errorf("无法解析 listen 地址 %q", raw)
			}
		}
	}
	if host == "*" {
		host = "0.0.0.0"
	}
	port := listenPort(value)
	ip, err := netip.ParseAddr(host)
	if port == 0 || err != nil || model.ValidateListenAddresses([]string{host}) != nil {
		return "", 0, fmt.Errorf("listen 需要固定的 IPv4 或 IPv6 地址及有效端口")
	}
	if slices.Contains(d.args, "proxy_protocol") || slices.Contains(d.args, "ipv6only=off") {
		return "", 0, fmt.Errorf("listen 的 PROXY 协议或 ipv6only=off 需要手动处理")
	}
	return ip.String(), port, nil
}

type listenGroup struct {
	plain, tls, quic []string
}

func (g *listenGroup) addresses() ([]string, error) {
	for _, addresses := range [][]string{g.plain, g.tls, g.quic} {
		if err := model.ValidateListenAddresses(addresses); err != nil {
			return nil, err
		}
		slices.Sort(addresses)
	}
	if len(g.plain) > 0 && len(g.tls) > 0 {
		return nil, fmt.Errorf("同端口的 HTTP 与 HTTPS 监听需要拆分站点")
	}
	if len(g.quic) > 0 && !slices.Equal(g.tls, g.quic) {
		return nil, fmt.Errorf("HTTP/3 和 HTTPS 的监听地址必须一致，不能自动扩大监听范围")
	}
	if len(g.tls) > 0 {
		return g.tls, nil
	}
	return g.plain, nil
}
