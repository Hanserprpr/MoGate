package nginximport

import (
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"mogate/internal/model"
)

// A standalone panel vhost is normally included by /www/server/nginx/conf/nginx.conf.
// Never search multiple directories for a missing include: a same-named file
// beside the vhost may contain different routing or access rules.
func configPrefix(path string) string {
	path = filepath.Clean(path)
	if filepath.Base(path) == "nginx.conf" {
		return filepath.Dir(path)
	}
	if strings.HasPrefix(path, "/www/server/panel/vhost/nginx/") {
		return "/www/server/nginx/conf"
	}
	return ""
}

// Match the whole generated certificate snippet, including both guards.
// Do not lex Lua as Nginx, run it, or include its contents in the report.
// Extra directives or nested blocks must go through normal parsing.
var panelVerification = regexp.MustCompile(`^\s*set\s+\$well_known\s+(?:''|"")\s*;\s*` +
	`if\s*\(\s*\$uri\s+~\s+"\^/\\?\.well-known/"\s*\)\s*\{\s*` +
	`set_by_lua_block\s+\$well_known\s*\{([^{}]+)\}\s*\}\s*` +
	`if\s*\(\s*\$well_known\s+!=\s+(?:""|'')\s*\)\s*\{\s*return\s+200\s+\$well_known\s*;\s*\}\s*$`)

func panelVerificationFile(file, text string) bool {
	if filepath.Base(filepath.Dir(file)) != "well-known" || !strings.HasSuffix(file, ".conf") {
		return false
	}
	m := panelVerification.FindStringSubmatch(text)
	return m != nil && strings.Contains(m[1], "ngx.var.document_root") && strings.Contains(m[1], "io.open") && strings.Contains(m[1], ":read(")
}

// Only remove a redundant allow all from a certificate location. All
// other ACLs (including inherited ones) still undergo normal validation.
func (c *ImportCandidate) certificateLocation(r model.PathRoute, body []directive, base content, label string) []directive {
	if r.Regex {
		switch r.Path {
		case `\.well-known`, `^/\.well-known`, `^/\.well-known/`:
		default:
			return body
		}
	} else if r.Path != "/.well-known" && r.Path != "/.well-known/" && r.Path != "/.well-known/acme-challenge/" {
		return body
	}
	for i, d := range body {
		if d.name != "allow" || d.body != nil || !slices.Equal(d.args, []string{"all"}) {
			continue
		}
		if len(body) == 1 && base.root == "" {
			// Do not expose this path through a catch-all upstream if the original
			// Nginx installation's implicit document root is unknown.
			c.review(d, label, "证书验证路径没有明确的 root，保留为 404，请手动核对验证目录")
			return []directive{{name: "return", args: []string{"404"}, file: d.file, line: d.line, generated: true}}
		}
		c.Report = append(c.Report, report(d, label, "converted", "证书验证路径允许全部来源"))
		return slices.Delete(slices.Clone(body), i, i+1)
	}
	return body
}

func (c *ImportCandidate) review(d directive, label, detail string) {
	c.manual = true
	c.Report = append(c.Report, report(d, label, "skipped", detail))
	c.Warnings = append(c.Warnings, detail)
}

func singleIf(d directive) []string {
	if d.name == "if" && len(d.body) == 1 && d.body[0].body == nil {
		return conditionArgs(d.args)
	}
	return nil
}

func panelRedirectCode(d directive) int {
	if d.name == "rewrite" && slices.Equal(d.args, []string{"^(/.*)$", "https://$host$1", "permanent"}) {
		return 301
	}
	if d.name == "return" || d.name == "rewrite" && len(d.args) == 3 {
		return httpsRedirect(d)
	}
	return 0
}

// Convert only complete same-host redirects. A flag assignment alone is
// not evidence that this listener should redirect all HTTP traffic.
func panelRedirectBlock(nodes []directive) (count, code int) {
	if len(nodes) == 0 {
		return 0, 0
	}
	flag := nodes[0]
	guarded := flag.name == "set" && flag.body == nil && (flag.arg(0) == "$isRedirection" || flag.arg(0) == "$isRedcert") && len(flag.args) == 2
	if guarded {
		if len(nodes) < 4 {
			return 0, 0
		}
		nodes = nodes[1:]
	}
	port := singleIf(nodes[0])
	if len(port) != 3 || port[0] != "$server_port" || port[2] != "443" || (port[1] != "!=" && port[1] != "!~") {
		return 0, 0
	}
	if !guarded {
		return 1, panelRedirectCode(nodes[0].body[0])
	}
	on := nodes[0].body[0]
	except := singleIf(nodes[1])
	if len(except) != 3 || except[0] != "$uri" || except[1] != "~" || (except[2] != "/\\.well-known/" && except[2] != `\.well-known/` && except[2] != `^/\.well-known/`) {
		return 0, 0
	}
	off := nodes[1].body[0]
	if on.name != "set" || len(on.args) != 2 || on.arg(0) != flag.arg(0) || off.name != "set" || !slices.Equal(off.args, flag.args) ||
		!((flag.arg(1) == "1" && on.arg(1) == "2") || (flag.arg(1) == "0" && on.arg(1) == "1")) {
		return 0, 0
	}
	last := nodes[2]
	test := singleIf(last)
	if !slices.Equal(test, []string{flag.arg(0), "!=", flag.arg(1)}) && !slices.Equal(test, []string{flag.arg(0), "=", on.arg(1)}) {
		return 0, 0
	}
	return 4, panelRedirectCode(last.body[0])
}

func (c *ImportCandidate) panelHTTPS(nodes []directive, mergeHTTP bool) ([]directive, int) {
	for i, d := range nodes {
		if d.name != "set" && d.name != "if" {
			continue
		}
		n, code := panelRedirectBlock(nodes[i:])
		if code == 0 {
			continue
		}
		// The native redirect runs before other rewrite rules. Do not
		// supersede an earlier guard or discard references to the flag.
		for j, other := range nodes {
			if j >= i && j < i+n {
				continue
			}
			if j < i && (other.name == "if" || other.name == "rewrite" || other.name == "return") {
				return nodes, 0
			}
			if n == 4 && usesPanelFlag(other) {
				return nodes, 0
			}
		}
		if mergeHTTP {
			c.review(d, "server", "已转换为同域 HTTPS 跳转，HTTP 入口仅保留墨关 ACME 验证，请手动核对其他验证路径")
		} else {
			c.review(d, "server", "没有绑定地址一致的 HTTP 80 入口，仅保留 HTTPS 443，请手动核对跳转")
			code = 0
		}
		return slices.Delete(slices.Clone(nodes), i, i+n), code
	}
	return nodes, 0
}

func usesPanelFlag(d directive) bool {
	for _, arg := range d.args {
		if strings.Contains(arg, "$") && (strings.Contains(strings.ToLower(arg), "isredirection") || strings.Contains(strings.ToLower(arg), "isredcert")) {
			return true
		}
	}
	return slices.ContainsFunc(d.body, usesPanelFlag)
}

// A panel redirect with a verification exception cannot be represented by
// ForceHTTPS. Keep separate listeners and evaluate the guard on HTTP only.
func splitPanel(block directive) []directive {
	start, code := -1, 0
	http, tls := false, false
	has497, hasVerification := false, false
	for i, d := range block.body {
		if d.name == "listen" {
			_, port, err := listenAddress(d)
			if err != nil || port != 80 && port != 443 {
				return nil
			}
			if port == 80 {
				if slices.Contains(d.args, "ssl") || slices.Contains(d.args, "quic") || slices.Contains(d.args, "http3") {
					return nil
				}
				http = true
			} else if slices.Contains(d.args, "ssl") {
				tls = true
			}
		}
		if d.name == "error_page" && slices.Equal(d.args, []string{"497", sameHostHTTPS}) {
			has497 = true
		}
		if d.name == "location" && (slices.Contains(d.args, "/.well-known") || slices.Contains(d.args, "/.well-known/") || slices.Contains(d.args, "\\.well-known")) && slices.ContainsFunc(d.body, func(n directive) bool { return n.name == "allow" && slices.Equal(n.args, []string{"all"}) }) {
			hasVerification = true
		}
		if d.name == "if" {
			if n, c := panelRedirectBlock(block.body[i:]); n == 1 && c != 0 {
				return nil
			}
		}
		if d.name == "set" && d.arg(0) == "$isRedcert" {
			n, c := panelRedirectBlock(block.body[i:])
			if n != 4 || c == 0 || start >= 0 {
				return nil
			}
			start, code = i, c
		}
	}
	if !http || !tls || start < 0 && !(has497 && hasVerification) {
		return nil
	}
	plain, secure := block, block
	plain.body, secure.body = nil, nil
	for i, d := range block.body {
		if i == start {
			guard := block.body[i+2]
			guard.args = []string{"($uri", "!~", "^/\\.well-known/)"}
			guard.body = []directive{{name: "return", args: []string{strconv.Itoa(code), sameHostHTTPS}, line: d.line, file: d.file, generated: true}}
			plain.body = append(plain.body, guard)
		}
		if start >= 0 && i >= start && i < start+4 {
			continue
		}
		if usesPanelFlag(d) {
			return nil
		}
		if d.name == "listen" {
			if _, port, _ := listenAddress(d); port == 80 {
				plain.body = append(plain.body, d)
				continue
			}
		}
		secure.body = append(secure.body, d)
		switch d.name {
		case "listen", "ssl_certificate", "ssl_certificate_key", "http2", "http3", "quic_retry", "quic_gso":
			continue
		case "error_page":
			if slices.Equal(d.args, []string{"497", sameHostHTTPS}) {
				continue
			}
		}
		plain.body = append(plain.body, d)
	}
	return []directive{plain, secure}
}
