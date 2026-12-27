package nginximport

import (
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"mogate/internal/model"
)

// Translate fixed stream destinations and TLS preread maps. Other variables
// are never resolved by dialing an address taken from the client.
func (p *parser) convertStream(block directive) error {
	pools := map[string]string{}
	maps := map[string]directive{}
	var defaults []directive
	for _, d := range block.body {
		switch d.name {
		case "upstream":
			if len(d.body) == 1 && d.body[0].name == "server" && len(d.body[0].args) == 1 {
				pools[d.arg(0)] = d.body[0].arg(0)
			}
		case "map":
			if d.arg(0) == "$ssl_preread_server_name" {
				maps[d.arg(1)] = d
			}
		case "server":
		default:
			defaults = append(defaults, d)
		}
	}
	resolve := func(dest string) string {
		if target := pools[dest]; target != "" {
			return target
		}
		return dest
	}
	for _, d := range block.body {
		if d.name != "server" {
			continue
		}
		c := ImportCandidate{ID: model.NewID("nginx"), SourceFile: d.file, Supported: true}
		cfg := &model.StreamConfig{Protocol: "tcp"}
		site := model.Site{Domains: []string{"*"}, Mode: "bypass", Stream: cfg, NodeID: p.opts.NodeID, Enabled: p.opts.DefaultEnabled}
		preread, denyAll, allowAll := false, false, false
		var target string
		options := slices.Concat(defaults, d.body)
		var upRate, downRate int64
		for i, option := range options {
			label := "stream server"
			if i < len(defaults) {
				label = "stream"
				if option.name == "allow" || option.name == "deny" {
					if slices.ContainsFunc(d.body, func(local directive) bool { return local.name == "allow" || local.name == "deny" }) {
						const note = "stream 和 server 同时设置了来源规则，请手动核对访问范围"
						c.reject(note)
						c.Report = append(c.Report, report(option, label, "unsupported", note))
						continue
					}
				} else if slices.ContainsFunc(d.body, func(local directive) bool { return local.name == option.name }) {
					c.Report = append(c.Report, report(option, label, "changed", "使用 server 内的覆盖项"))
					continue
				}
			}
			arg := option.arg(0)
			status, detail := "converted", ""
			switch option.name {
			case "listen":
				if site.ListenPort != 0 || slices.Contains(option.args, "ssl") || slices.Contains(option.args, "proxy_protocol") || listenPort(arg) == 0 {
					status, detail = "unsupported", "仅支持一个有效的透明 TCP 或 UDP 监听端口"
				}
				if host, _, err := net.SplitHostPort(arg); err == nil && host != "" && host != "0.0.0.0" && host != "::" && host != "*" {
					status, detail = "unsupported", "四层监听绑定了指定来源接口，不能自动扩大监听范围"
				}
				site.ListenPort = listenPort(arg)
				if slices.Contains(option.args, "udp") {
					cfg.Protocol = "udp"
				}
			case "proxy_pass":
				if target != "" || len(option.args) != 1 {
					status, detail = "unsupported", "无法转换重复或无效的四层目标"
				}
				target = arg
			case "ssl_preread":
				if arg != "on" && arg != "off" {
					status, detail = "unsupported", "无法转换 ssl_preread"
				}
				preread = arg == "on"
			case "proxy_upload_rate", "proxy_download_rate":
				rate, ok := sizeValue(arg)
				if !ok || rate%1024 != 0 || rate > 1<<34 {
					status, detail = "unsupported", "四层限速需为整数 KiB/s"
				}
				if option.name == "proxy_upload_rate" {
					upRate = rate
				} else {
					downRate = rate
				}
			case "error_log", "log_format", "access_log", "resolver", "resolver_timeout":
				status, detail = "skipped", "四层日志与解析配置需手动核对"
				c.manual = true
				c.Warnings = append(c.Warnings, detail)
			case "proxy_timeout", "proxy_connect_timeout":
				n, ok := parseExpires(arg)
				if !ok || n < 1 {
					status, detail = "unsupported", "无法转换四层超时"
				}
				if option.name == "proxy_timeout" {
					cfg.IdleTimeoutSec = n
				} else {
					cfg.ConnectTimeoutSec = n
				}
			case "allow":
				if denyAll || allowAll || len(option.args) != 1 {
					status, detail = "unsupported", "无法保留来源规则的先后顺序"
				} else if arg == "all" {
					allowAll = true
				} else {
					cfg.AllowedCIDRs = append(cfg.AllowedCIDRs, arg)
				}
			case "deny":
				if arg != "all" || len(option.args) != 1 || len(cfg.AllowedCIDRs) == 0 || denyAll || allowAll {
					status, detail = "unsupported", "仅支持一组 allow 来源后以 deny all 结尾"
				}
				denyAll = true
			default:
				status, detail = "unsupported", "未转换四层指令 "+option.name
			}
			if status == "unsupported" {
				c.reject(detail)
			}
			c.Report = append(c.Report, report(option, label, status, detail))
		}
		if upRate != downRate {
			const note = "上下行限速不一致，无法自动转换为统一的单会话限速"
			c.reject(note)
			c.Report = append(c.Report, report(d, "stream server", "unsupported", note))
		} else {
			cfg.LimitRateKB = int(upRate / 1024)
		}
		if target == "" {
			p.plan.Report = append(p.plan.Report, report(d, "stream", "unsupported", "缺少四层 proxy_pass"))
			continue
		}
		if table, ok := maps[target]; ok && preread {
			hostnames := false
			status, detail := "changed", "按 TLS SNI 匹配并透传，仅接收有效的 TLS 握手"
			for j, row := range table.body {
				if j == 0 && row.name == "hostnames" && len(row.args) == 0 {
					hostnames = true
					continue
				}
				wildcard := strings.HasPrefix(row.name, "*.") || strings.HasPrefix(row.name, ".")
				if len(row.args) != 1 || row.name == "" || row.arg(0) == "" || strings.ContainsAny(row.name, "$~") || wildcard && !hostnames || strings.Contains(strings.TrimPrefix(row.name, "*."), "*") {
					status, detail = "unsupported", "SNI map 仅支持固定域名或 hostnames 下的前置通配域名"
					c.reject(detail)
					continue
				}
				dest := resolve(row.arg(0))
				switch {
				case row.name == "default":
					cfg.Target = dest
				case strings.HasPrefix(row.name, "."):
					cfg.SNI = append(cfg.SNI, model.SNIRoute{Name: row.name[1:], Target: dest}, model.SNIRoute{Name: "*" + row.name, Target: dest})
				default:
					cfg.SNI = append(cfg.SNI, model.SNIRoute{Name: row.name, Target: dest})
				}
			}
			c.Report = append(c.Report, report(table, "stream", status, detail))
		} else {
			cfg.Target = resolve(target)
		}
		if len(cfg.AllowedCIDRs) > 0 && !denyAll {
			c.reject("来源白名单没有配套 deny all，请确认原策略")
		}
		if site.ListenPort == 0 {
			c.reject("四层 server 缺少有效监听端口")
		}
		check := func(addr string) {
			host, port, err := net.SplitHostPort(addr)
			n, _ := strconv.Atoi(port)
			if err != nil || host == "" || n < 1 || n > 65535 || strings.Contains(addr, "$") {
				c.reject("四层目标需要固定的主机:端口")
			}
		}
		if cfg.Target != "" || len(cfg.SNI) == 0 {
			check(cfg.Target)
		}
		for _, rule := range cfg.SNI {
			check(rule.Target)
		}
		site.Name = fmt.Sprintf("%s %d", strings.ToUpper(cfg.Protocol), site.ListenPort)
		model.NormalizeSite(&site)
		c.Site = site
		c.Recommended = c.Supported && !c.manual
		c.Warnings = append(c.Warnings, "四层转发不执行 HTTP 防护，请核对端口和来源白名单")
		if err := p.appendCandidate(c); err != nil {
			return err
		}
	}
	return nil
}
