package model

import (
	"fmt"
	"slices"
)

// PanelHTTP is a second listener, never a second persisted site. Its addresses
// are explicit so adding an HTTP IPv6 socket cannot also expose TLS on IPv6.
type PanelHTTP struct {
	Addresses    []string `json:"addresses"`
	RedirectRoot bool     `json:"redirect_root,omitempty"`
}

// HTTPView derives the cleartext routing table from the same business routes.
// The derived view must not be stored or used as the TLS site's policy input.
func (s Site) HTTPView() (Site, error) {
	if s.Web == nil || s.Web.PanelHTTP == nil {
		return Site{}, fmt.Errorf("未配置 HTTP 入口")
	}
	b := s.Web.PanelHTTP
	if !s.TLSEnabled || s.ListenPort != 443 || s.Stream != nil || s.Web.RedirectPort != 0 || s.ForceHTTPS || s.Web.ClientCAPEM != "" || !s.Web.BaotaCompat || len(b.Addresses) == 0 {
		return Site{}, fmt.Errorf("合并入口要求宝塔兼容、HTTPS 443 和独立的 HTTP 监听地址，不能叠加强制跳转或访客证书验证")
	}
	if err := ValidateListenAddresses(b.Addresses); err != nil {
		return Site{}, err
	}
	NormalizeSite(&s)
	s.ListenAddresses = canonicalAddresses(b.Addresses)
	s.ListenPort = 80
	s.TLSEnabled, s.HTTP3Enabled, s.AutoTLS = false, false, false
	s.CertPEM, s.KeyPEM = "", ""
	s.Web.PanelHTTP = nil
	s.Web.HTTP2 = false
	s.MergedPlain = true
	if b.RedirectRoot {
		s.Web.BaotaRedirectFirst = true
		s.Web.DefaultProxy = nil
		s.Upstream, s.Upstreams = "", nil
		// A redirecting listener must not inherit new TLS-only business paths.
		filtered := make([]PathRoute, 0, len(s.Routes)+1)
		for _, r := range s.Routes {
			switch {
			case r.Path == "/.well-known" && r.Root != "" && !r.Regex && !r.Exact:
				r.Path = "/.well-known/"
			case r.Exact && (r.Path == "/.well-known/oauth-authorization-server" || r.Path == "/.well-known/oauth-protected-resource/mcp"):
			default:
				continue
			}
			filtered = append(filtered, r)
		}
		s.Routes = append(filtered, PathRoute{Path: "/", Priority: true, Redirect: &Redirect{Code: 301, Location: "https://$host$request_uri"}})
	}
	return s, nil
}

func (s Site) HasPanelHTTP() bool { return s.Web != nil && s.Web.PanelHTTP != nil }

func (b *PanelHTTP) Clone() *PanelHTTP {
	if b == nil {
		return nil
	}
	return &PanelHTTP{Addresses: slices.Clone(b.Addresses), RedirectRoot: b.RedirectRoot}
}
