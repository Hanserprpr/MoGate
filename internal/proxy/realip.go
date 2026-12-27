package proxy

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"golang.org/x/net/http/httpguts"
	"mogate/internal/model"
)

// RealIPResolver is immutable after configuration validation. A nil resolver
// (e.g. before the first reload) always uses the TCP peer.
type RealIPResolver struct {
	mode, header string
	trusted      []netip.Prefix
}

func NewRealIPResolver(s model.Settings) (*RealIPResolver, error) {
	model.NormalizeSettings(&s)
	switch s.RealIPMode {
	case "direct", "xff", "header":
	default:
		return nil, fmt.Errorf("invalid real_ip_mode %q", s.RealIPMode)
	}
	if !httpguts.ValidHeaderFieldName(s.RealIPHeader) {
		return nil, fmt.Errorf("invalid real_ip_header %q", s.RealIPHeader)
	}
	resolver := &RealIPResolver{mode: s.RealIPMode, header: http.CanonicalHeaderKey(s.RealIPHeader)}
	for i, value := range s.TrustedProxies {
		p, err := netip.ParsePrefix(strings.TrimSpace(value))
		if err != nil || (p.Addr().Is4In6() && p.Bits() < 96) {
			return nil, fmt.Errorf("invalid trusted_proxies[%d] CIDR %q", i, value)
		}
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		resolver.trusted = append(resolver.trusted, p.Masked())
	}
	return resolver, nil
}

func (s *RealIPResolver) trusts(ip netip.Addr) bool {
	for _, p := range s.trusted {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *RealIPResolver) Resolve(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host // Never trust headers for an unknown peer.
	}
	peer = peer.WithZone("").Unmap()
	if s == nil || s.mode == "direct" || !s.trusts(peer) {
		return peer.String()
	}
	if s.mode == "header" {
		// The configured header must contain exactly one address.
		if values := r.Header.Values(s.header); len(values) == 1 {
			if ip, err := netip.ParseAddr(strings.TrimSpace(values[0])); err == nil && ip.Zone() == "" {
				return ip.Unmap().String()
			}
		}
		return peer.String()
	}

	// Repeated XFF fields form one chain, in wire order. Scan from the
	// trusted end without splitting or allocating a potentially large list.
	values := r.Header.Values("X-Forwarded-For")
	for i := len(values) - 1; i >= 0; i-- {
		line := values[i]
		for {
			j := strings.LastIndexByte(line, ',')
			ip, err := netip.ParseAddr(strings.TrimSpace(line[j+1:]))
			if err == nil && ip.Zone() == "" && !s.trusts(ip.Unmap()) {
				return ip.Unmap().String()
			}
			if j < 0 {
				break
			}
			line = line[:j]
		}
	}
	return peer.String()
}
