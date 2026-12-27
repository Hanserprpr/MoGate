package nginximport

import (
	"net/netip"
	"strings"

	"golang.org/x/net/http/httpguts"
	"mogate/internal/model"
)

// Nginx inherits the address list as a group, independently of header and recursion.
func (v *content) realIPDirective(d directive, scope contentScope) (string, string) {
	if scope == locationScope {
		return "unsupported", "真实 IP 在路径匹配前确定，无法迁移路径级可信代理"
	}
	if len(d.args) != 1 || d.body != nil {
		return "unsupported", "真实 IP 指令需要一个固定参数"
	}
	if v.web.RealIP == nil {
		v.web.RealIP = &model.SiteRealIP{Header: "X-Real-IP"}
	}
	cfg := v.web.RealIP
	value := d.arg(0)
	switch d.name {
	case "set_real_ip_from":
		if !v.localTrust {
			cfg.TrustedProxies = nil
			v.localTrust = true
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			addr, err := netip.ParseAddr(value)
			if err != nil || addr.Zone() != "" {
				return "unsupported", "可信代理仅支持 IP 地址或 CIDR"
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if len(cfg.TrustedProxies) >= 1024 || prefix.Addr().Is4In6() && prefix.Bits() < 96 {
			return "unsupported", "可信代理数量或地址范围无效"
		}
		cfg.TrustedProxies = append(cfg.TrustedProxies, prefix.Masked().String())
		if prefix.Bits() == 0 || prefix.Addr().Is4In6() && prefix.Bits() == 96 {
			return "skipped", "可信代理范围覆盖全部地址，启用前请缩小范围"
		}
	case "real_ip_header":
		if !httpguts.ValidHeaderFieldName(value) || strings.EqualFold(value, "proxy_protocol") || len(value) > 128 {
			return "unsupported", "请使用固定的真实 IP 请求头，暂不支持 PROXY 协议"
		}
		cfg.Header = value
	case "real_ip_recursive":
		if value != "on" && value != "off" {
			return "unsupported", "real_ip_recursive 仅支持 on 或 off"
		}
		cfg.Recursive = value == "on"
	}
	return "converted", ""
}
