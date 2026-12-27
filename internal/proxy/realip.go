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
	recursive    bool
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
	if s.mode == "site" {
		return s.resolveChain(peer, r.Header.Values(s.header)).String()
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

// Site overrides never inherit the global trust list, even when empty.
func siteRealIPResolver(cfg model.SiteRealIP) (*RealIPResolver, error) {
	if len(cfg.Header) == 0 || len(cfg.Header) > 128 || strings.EqualFold(cfg.Header, "proxy_protocol") || len(cfg.TrustedProxies) > 1024 {
		return nil, fmt.Errorf("invalid web.real_ip header or proxy count")
	}
	trusted := cfg.TrustedProxies
	if trusted == nil {
		trusted = []string{}
	}
	resolver, err := NewRealIPResolver(model.Settings{RealIPMode: "header", RealIPHeader: cfg.Header, TrustedProxies: trusted})
	if err != nil {
		return nil, err
	}
	resolver.mode = "site"
	resolver.recursive = cfg.Recursive
	return resolver, nil
}

// Walk only the verified suffix. Never skip a malformed hop to reach an
// earlier value. Nonrecursive processing takes the last address exactly once.
func (s *RealIPResolver) resolveChain(peer netip.Addr, values []string) netip.Addr {
	if !strings.EqualFold(s.header, "X-Forwarded-For") && len(values) > 1 {
		return peer
	}
	for i := len(values) - 1; i >= 0; i-- {
		line := values[i]
		for {
			j := strings.LastIndexByte(line, ',')
			token := strings.TrimSpace(line[j+1:])
			addr, err := netip.ParseAddr(token)
			if err != nil {
				ap, err := netip.ParseAddrPort(token)
				if err != nil || ap.Port() == 0 {
					return peer
				}
				addr = ap.Addr()
			}
			if addr.Zone() != "" {
				return peer
			}
			peer = addr.Unmap()
			if !s.recursive || !s.trusts(peer) {
				return peer
			}
			if j < 0 {
				break
			}
			line = line[:j]
		}
	}
	return peer
}
