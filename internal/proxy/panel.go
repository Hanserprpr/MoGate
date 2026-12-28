package proxy

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"

	"mogate/internal/model"
)

// A panel server rewrite may finish the request before origin verification.
// Only a terminal redirect can take this path. Never forward content here.
func panelRedirectRoute(t model.PathRoute) bool {
	return t.Path == "/" && t.Priority && !t.Regex && !t.Exact && len(t.When) == 0 &&
		t.Redirect != nil && t.Redirect.Code == http.StatusMovedPermanently &&
		t.Redirect.Location == "https://$host$request_uri"
}

func (r *route) panelRedirectFirst(s *requestState) bool {
	w, req, t := r.site.Web, s.request, s.location
	if w == nil || !w.BaotaRedirectFirst || req.TLS != nil || t == nil ||
		!panelRedirectRoute(t.PathRoute) || s.code != http.StatusMovedPermanently ||
		s.policy.Auth != nil || strings.Contains(req.URL.Path, "/.well-known/") ||
		strings.HasPrefix(req.URL.Path, "/__mogate_") {
		return false
	}
	// A single listener can select its only site even for an unrelated Host.
	host, port, explicit := strings.Cut(req.Host, ":")
	host = strings.ToLower(host)
	return (!explicit || port == "80") && host != "" && strings.Trim(host, "abcdefghijklmnopqrstuvwxyz0123456789.-") == "" &&
		slices.Contains(r.site.Domains, host) && s.redirect == "https://"+host+req.URL.RequestURI()
}

// The TLS reader can consume part of a plain request. Replay those bytes
// under the handshake deadline and never redirect by default-vhost fallback.
func (l *listener) redirectPlain(c net.Conn) bool {
	h, ok := c.(*helloConn)
	if !ok || len(h.plain) == 0 {
		return false
	}
	in := io.LimitReader(io.MultiReader(bytes.NewReader(h.plain), h.Conn), 16<<10)
	req, err := http.ReadRequest(bufio.NewReader(in))
	if err != nil || req.URL.IsAbs() || !strings.HasPrefix(req.RequestURI, "/") || strings.ContainsAny(req.RequestURI, "\r\n\\#") {
		return false
	}
	name := hostName(req.Host)
	if name == "" || strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789.-") != "" {
		return false
	}
	v := (*l.manager.routes.Load())[l.key]
	if v == nil || !v.tlsEnabled {
		return false
	}
	r := v.byName[name]
	if r == nil || r.site.Web == nil || !(r.site.Web.Redirect497 || r.site.Web.BaotaCompat) {
		return false
	}
	fmt.Fprintf(c, "HTTP/1.1 302 Found\r\nLocation: https://%s%s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", name, req.RequestURI)
	return true
}

// Append only verified proxy hops. Do not copy a caller-controlled prefix.
func (s *RealIPResolver) forwardedChain(r *http.Request, ip string) string {
	if s == nil || !(s.mode == "xff" || s.mode == "site" && strings.EqualFold(s.header, "X-Forwarded-For")) {
		return ip
	}
	addr, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !s.trusts(addr.Addr().Unmap()) || addr.Addr().Unmap().String() == ip {
		return ip
	}
	hops := []string{addr.Addr().Unmap().String()}
	values := r.Header.Values("X-Forwarded-For")
	for i := len(values) - 1; i >= 0; i-- {
		line := values[i]
		for len(hops) < 32 {
			j := strings.LastIndexByte(line, ',')
			a, err := netip.ParseAddr(strings.TrimSpace(line[j+1:]))
			if err != nil || a.Zone() != "" {
				return ip
			}
			a = a.Unmap()
			hops = append(hops, a.String())
			if a.String() == ip {
				slices.Reverse(hops)
				return strings.Join(hops, ", ")
			}
			if !s.trusts(a) {
				return ip
			}
			if j < 0 {
				break
			}
			line = line[:j]
		}
		if len(hops) >= 32 {
			return ip
		}
	}
	return ip
}

func (r *route) verificationFile(t *pathTarget, uri string) bool {
	if r.site.Web == nil || !r.site.Web.BaotaCompat || t.Alias || !strings.HasPrefix(uri, "/.well-known/") {
		return false
	}
	if t.Regex {
		return t.Path == "\\.well-known" || t.Path == "^/\\.well-known" || t.Path == "^/\\.well-known/"
	}
	return t.Path == "/.well-known" || t.Path == "/.well-known/" || t.Path == "/.well-known/acme-challenge/"
}

func verificationRoot(root *os.Root) *os.Root {
	info, err := root.Lstat(".well-known")
	if err != nil || !info.IsDir() {
		return nil
	}
	sub, err := root.OpenRoot(".well-known")
	if err != nil {
		return nil
	}
	current, err := sub.Stat(".")
	if err != nil || !os.SameFile(info, current) {
		sub.Close()
		return nil
	}
	return sub
}
