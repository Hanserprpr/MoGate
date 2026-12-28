package main

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"mogate/internal/nginximport"
)

// The shell uses the leading status tags for its confirmation prompt.
// Classification, validation and the set of sites saved are shared with verbose mode.
type nginxSummary struct {
	counts   map[string]int
	autoTLS  int
	changes  map[string]bool
	reported map[string]bool
	issues   []string
	warnings []string
}

func newNginxSummary() nginxSummary {
	return nginxSummary{
		counts:   make(map[string]int),
		changes:  make(map[string]bool),
		reported: make(map[string]bool),
	}
}

func nginxChangeGroup(name string) string {
	switch name {
	case "ssl_certificate", "ssl_certificate_key", "ssl_protocols", "ssl_ciphers", "ssl_session_cache", "ssl_session_timeout", "ssl_prefer_server_ciphers":
		return "TLS"
	case "access_log", "error_log", "log_format":
		return "日志"
	case "proxy_http_version", "proxy_set_header":
		return "回源协议与标头"
	case "types", "types_hash_max_size", "types_hash_bucket_size":
		return "MIME 类型"
	case "sendfile", "tcp_nopush", "tcp_nodelay", "keepalive_timeout":
		return "连接与传输"
	case "server_tokens":
		return "服务器标识"
	default:
		return name
	}
}

func (s *nginxSummary) addReport(rows []nginximport.DirectiveReport) {
	for _, r := range rows {
		switch r.Status {
		case "skipped", "unsupported":
		case "changed":
			if !strings.Contains(r.Detail, "手动核对") {
				s.changes[nginxChangeGroup(r.Directive)] = true
				s.reported[r.Detail] = true
				continue
			}
		default:
			continue
		}
		// An http-level directive can be inherited by every server. Keep
		// separate locations even when their explanations are identical.
		line := fmt.Sprintf("%s:%d %s · %s %s", r.File, r.Line, r.Scope, r.Directive, r.Detail)
		if !s.reported[line] {
			s.issues = append(s.issues, line)
			s.reported[line] = true
		}
		s.reported[r.Detail] = true
	}
}

func (s *nginxSummary) site(out io.Writer, c nginximport.ImportCandidate, status, badge string) {
	s.counts[status]++
	site := c.Site
	name := strings.Join(site.Domains, ", ")
	if name == "" {
		name = site.Name
	}
	fmt.Fprintf(out, "[%s] %s :%d [%s]", status, name, site.ListenPort, badge)
	if len(site.ListenAddresses) > 0 {
		fmt.Fprint(out, "  ", strings.Join(site.ListenAddresses, ", "))
	}
	if len(c.Conflicts) > 0 || status == "跳过-不支持" || !c.Recommended {
		sources := map[string]bool{}
		for _, r := range c.Report {
			if r.Directive == "listen" {
				source := fmt.Sprintf("%s:%d", r.File, r.Line)
				if !sources[source] {
					fmt.Fprint(out, "  ", source)
					sources[source] = true
				}
			}
		}
	}
	fmt.Fprintln(out)
	if site.TLSEnabled && !c.CertImported {
		s.autoTLS++
	}
	s.addReport(c.Report)
	s.warnings = append(s.warnings, c.Warnings...)
	s.warnings = append(s.warnings, c.Conflicts...)
}

func (s *nginxSummary) print(out io.Writer, global []string) {
	n := s.counts
	fmt.Fprintf(out, "\n可导入 %d · 禁用草稿 %d · 待核对 %d · 冲突 %d · 不支持 %d\n",
		n["可导入"], n["禁用草稿"], n["跳过-需核对"], n["跳过-冲突"], n["跳过-不支持"])
	for _, issue := range s.issues {
		fmt.Fprintln(out, "  !", issue)
	}
	if s.autoTLS > 0 {
		fmt.Fprintf(out, "警告：%d 个站点未导入本地证书，预览为自动证书（ACME）。\n", s.autoTLS)
	}
	if len(s.changes) > 0 {
		var names []string
		for name := range s.changes {
			names = append(names, name)
		}
		slices.Sort(names)
		fmt.Fprintf(out, "请核对以下差异：%s\n", strings.Join(names, "、"))
	}
	for _, warnings := range [][]string{global, s.warnings} {
		for _, warning := range warnings {
			key := strings.TrimPrefix(warning, "http 块：")
			if s.reported[key] || strings.HasPrefix(key, "未导入本地证书文件，已设为自动证书") {
				continue
			}
			fmt.Fprintln(out, "警告：", warning)
			s.reported[key] = true
		}
	}
	fmt.Fprintln(out, "查看完整报告请在 mogate-ctl 命令后加 --verbose。")
}
