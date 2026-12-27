package semantic

import (
	"net/netip"
	"strings"
)

type targetClass uint8

const (
	specialTarget targetClass = iota
	internalTarget
	publicTarget
)

var (
	sharedIPv4 = netip.MustParsePrefix("100.64.0.0/10") // RFC 6598, outside IsPrivate.
	publicIPv6 = netip.MustParsePrefix("2000::/3")
	special    = [...]netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2002::/16"),
	}
)

// Both SSRF detection and CRS review use the same classification. Reserved
// addresses alone neither establish an attack nor justify clearing an alert.
func classifyIP(ip netip.Addr) targetClass {
	zoned := ip.Zone() != ""
	ip = ip.Unmap()
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || sharedIPv4.Contains(ip) {
		return internalTarget
	}
	if zoned || !ip.IsGlobalUnicast() || ip.Is6() && !publicIPv6.Contains(ip) {
		return specialTarget
	}
	for _, prefix := range special {
		if prefix.Contains(ip) {
			return specialTarget
		}
	}
	return publicTarget
}

// A parent segment only escapes when it consumes more than the supplied
// prefix. Treat both platform separators alike without allocating a stack.
func escapesRoot(v string, minParents int) bool {
	depth, parents := 0, 0
	escaped := false
	for len(v) > 0 {
		i := strings.IndexAny(v, "/\\")
		if i < 0 {
			i = len(v)
		}
		switch v[:i] {
		case "", ".":
		case "..":
			parents++
			depth--
			escaped = escaped || depth < 0
			if escaped && parents >= minParents {
				return true
			}
		default:
			depth++
		}
		v = v[min(i+1, len(v)):]
	}
	return false
}

// Only transport metadata has a known root. An ordinary parameter may
// legitimately hold a relative link or an absolute URL path.
func pathViolation(f field) bool {
	v := f.Value
	switch f.Location {
	case "upload":
		return strings.HasPrefix(v, "/") || strings.HasPrefix(v, "\\") ||
			len(v) >= 2 && alpha(v[0]) && v[1] == ':' ||
			strings.Contains(v, "..") && escapesRoot(v, 1)
	case "path":
		return f.canonical && strings.Contains(v, "..") && escapesRoot(v, 1)
	case "form", "query", "json", "xml":
		return strings.Contains(v, "..") &&
			!strings.ContainsAny(v, "?#\r\n") && !strings.Contains(v, "://") && escapesRoot(v, 2)
	}
	return false
}
