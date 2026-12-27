// Package nginximport converts HTTP reverse proxy configurations into MoGate sites.
package nginximport

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"mogate/internal/model"
)

type ParseOptions struct {
	ReadFile       func(path string) ([]byte, error)
	BaseDir        string
	IncludeCerts   bool
	DefaultMode    string
	DefaultEnabled bool
	NodeID         string
}

type ImportCandidate struct {
	ID             string     `json:"id"`
	SourceFile     string     `json:"source_file"`
	Supported      bool       `json:"supported"`
	Recommended    bool       `json:"recommended"`
	RedirectMerged bool       `json:"redirect_merged"`
	CertImported   bool       `json:"cert_imported"`
	Warnings       []string   `json:"warnings,omitempty"`
	Conflicts      []string   `json:"conflicts,omitempty"`
	Site           model.Site `json:"site"`
}

type ImportPlan struct {
	ScannedFiles []string          `json:"scanned_files"`
	Warnings     []string          `json:"warnings,omitempty"`
	Candidates   []ImportCandidate `json:"candidates"`
}

type directive struct {
	name, file string
	args       []string
	body       []directive // nil for a simple directive
}

func (d directive) arg(i int) string {
	if i >= len(d.args) {
		return ""
	}
	return d.args[i]
}

type lexer struct {
	text      string
	pos, line int
}

// Return punctuation separately so quoted delimiters remain ordinary words.
func (l *lexer) next() (string, byte, error) {
	var word strings.Builder
	var quote byte
	started := false
	for l.pos < len(l.text) {
		c := l.text[l.pos]
		if quote == 0 {
			switch c {
			case ' ', '\t', '\r', '\n', '#', ';', '{', '}':
				if started {
					return word.String(), 0, nil
				}
				l.pos++
				switch c {
				case '#':
					for l.pos < len(l.text) && l.text[l.pos] != '\n' {
						l.pos++
					}
				case '\n':
					l.line++
				case ';', '{', '}':
					return "", c, nil
				}
				continue
			}
		}
		started = true
		l.pos++
		switch {
		case c == '\\':
			if l.pos == len(l.text) {
				return "", 0, fmt.Errorf("缺少转义字符")
			}
			c = l.text[l.pos]
			l.pos++
			switch c {
			case 'n':
				c = '\n'
			case 'r':
				c = '\r'
			case 't':
				c = '\t'
			}
		case c == quote && quote != 0:
			quote = 0
			continue
		case quote == 0 && (c == '\'' || c == '"'):
			quote = c
			continue
		case c == '$' && l.pos < len(l.text) && l.text[l.pos] == '{':
			end := strings.IndexByte(l.text[l.pos:], '}')
			if end < 0 {
				return "", 0, fmt.Errorf("变量未闭合")
			}
			word.WriteString(l.text[l.pos-1 : l.pos+end+1])
			l.pos += end + 1
			continue
		case c == '\n':
			l.line++
		}
		word.WriteByte(c)
	}
	if quote != 0 {
		return "", 0, fmt.Errorf("引号未闭合")
	}
	if started {
		return word.String(), 0, nil
	}
	return "", 'E', nil
}

func (l *lexer) block(file string, depth int) ([]directive, error) {
	if depth > 128 {
		return nil, fmt.Errorf("配置块嵌套过深")
	}
	out := []directive{}
	var words []string
	for {
		w, k, err := l.next()
		if err != nil {
			return nil, err
		}
		switch k {
		case 0:
			words = append(words, w)
		case 'E', '}':
			if len(words) > 0 {
				return nil, fmt.Errorf("指令缺少分号")
			}
			if (depth == 0) != (k == 'E') {
				return nil, fmt.Errorf("配置块括号不匹配")
			}
			return out, nil
		default:
			if len(words) == 0 || words[0] == "" {
				return nil, fmt.Errorf("缺少指令名称")
			}
			d := directive{name: words[0], file: file, args: words[1:]}
			words = nil
			if k == '{' {
				d.body, err = l.block(file, depth+1)
				if err != nil {
					return nil, err
				}
			}
			out = append(out, d)
		}
	}
}

type parser struct {
	opts           ParseOptions
	plan           ImportPlan
	visited        map[string]bool
	active         map[string]bool
	pools          map[string]pool
	remaining      int
	remainingBytes int
}

func newParser(opts ParseOptions) *parser {
	if opts.DefaultMode == "" {
		opts.DefaultMode = "observe"
	}
	return &parser{
		opts: opts, plan: ImportPlan{ScannedFiles: []string{}, Candidates: []ImportCandidate{}},
		visited: map[string]bool{}, active: map[string]bool{}, pools: map[string]pool{},
		remaining: 100000, remainingBytes: 32 << 20,
	}
}

func ParseConfig(config string, opts ParseOptions) (*ImportPlan, error) {
	p := newParser(opts)
	nodes, err := p.parse(config, "<paste>", 0)
	if err != nil {
		return nil, err
	}
	return p.convert(nodes)
}

func (p *parser) parse(config, file string, depth int) ([]directive, error) {
	l := lexer{text: strings.TrimPrefix(config, "\ufeff"), line: 1}
	nodes, err := l.block(file, 0)
	if err != nil {
		return nil, fmt.Errorf("%s:%d: %w", file, l.line, err)
	}
	return p.expand(nodes, depth), nil
}

func (p *parser) resolve(file, path string) string {
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	base := p.opts.BaseDir
	if base == "" {
		base = filepath.Dir(file)
	}
	return filepath.Join(base, path)
}

func (p *parser) expand(nodes []directive, depth int) []directive {
	out := make([]directive, 0, len(nodes))
	for _, d := range nodes {
		if d.name != "include" {
			if len(d.body) > 0 {
				d.body = p.expand(d.body, depth)
			}
			out = append(out, d)
			continue
		}
		if p.opts.ReadFile == nil {
			const msg = "忽略外部 include 文件，请直接粘贴包含 server 块的完整配置"
			if !slices.Contains(p.plan.Warnings, msg) {
				p.plan.Warnings = append(p.plan.Warnings, msg)
			}
			continue
		}
		if depth >= 8 || d.arg(0) == "" {
			p.plan.Warnings = append(p.plan.Warnings, "忽略空路径或超过 8 层的 include")
			continue
		}
		pattern := p.resolve(d.file, d.arg(0))
		paths, err := matchFiles(pattern)
		if err != nil || len(paths) == 0 {
			if !strings.ContainsAny(pattern, "*?[") {
				p.plan.Warnings = append(p.plan.Warnings, "include 未匹配文件: "+pattern)
			}
			continue
		}
		for _, path := range paths {
			if len(p.visited) >= 256 {
				p.limitWarning()
				break
			}
			sub, err := p.read(path, depth+1)
			if err != nil {
				p.plan.Warnings = append(p.plan.Warnings, err.Error())
				continue
			}
			out = append(out, sub...)
		}
	}
	return out
}

func matchFiles(pattern string) ([]string, error) {
	if strings.ContainsAny(pattern, "*?[") {
		return filepath.Glob(pattern)
	}
	return []string{pattern}, nil
}

func (p *parser) limitWarning() {
	const msg = "已达到 256 个配置文件上限"
	if !slices.Contains(p.plan.Warnings, msg) {
		p.plan.Warnings = append(p.plan.Warnings, msg)
	}
}

func (p *parser) read(path string, depth int) ([]directive, error) {
	path = filepath.Clean(path)
	key, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if resolved, err := filepath.EvalSymlinks(key); err == nil {
		key = resolved
	}
	if p.active[key] {
		return nil, fmt.Errorf("忽略循环 include: %s", path)
	}
	if p.visited[key] {
		return nil, nil
	}
	p.visited[key] = true
	p.active[key] = true
	defer delete(p.active, key)
	data, err := p.opts.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return nil, fmt.Errorf("无权读取 %s（非 root 服务账号无法访问私有目录；如含站点或回源规则，请改用 sudo mogate-ctl import-nginx 或手动核对）", path)
		}
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	p.plan.ScannedFiles = append(p.plan.ScannedFiles, path)
	return p.parse(string(data), path, depth)
}

func DefaultLocalNginxPaths() []string {
	var paths []string
	for _, pattern := range []string{
		"/etc/nginx/nginx.conf", "/etc/nginx/conf.d/*.conf", "/etc/nginx/sites-enabled/*",
		"/www/server/panel/vhost/nginx/*.conf",
		"/opt/1panel/apps/openresty/openresty/conf/conf.d/*.conf",
	} {
		matches, _ := filepath.Glob(pattern)
		for _, path := range matches {
			if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
				paths = append(paths, path)
			}
		}
	}
	return paths
}

func ParseLocalNginx(paths []string, opts ParseOptions) (*ImportPlan, error) {
	if opts.ReadFile == nil {
		opts.ReadFile = func(path string) ([]byte, error) {
			info, err := os.Stat(path)
			if err != nil {
				return nil, err
			}
			if !info.Mode().IsRegular() {
				return nil, fmt.Errorf("忽略非常规文件")
			}
			return os.ReadFile(path)
		}
	}
	if len(paths) == 0 {
		paths = DefaultLocalNginxPaths()
	}
	p := newParser(opts)
	var nodes []directive
	var lastErr error
	for _, pattern := range paths {
		files, err := matchFiles(pattern)
		if err != nil {
			return nil, err
		}
		if len(files) == 0 {
			p.plan.Warnings = append(p.plan.Warnings, "未匹配配置文件: "+pattern)
		}
		for _, file := range files {
			if info, err := os.Stat(file); err == nil && info.IsDir() {
				entries, err := os.ReadDir(file)
				if err != nil {
					return nil, err
				}
				for _, entry := range entries {
					if !strings.HasPrefix(entry.Name(), ".") && !entry.IsDir() {
						files = append(files, filepath.Join(file, entry.Name()))
					}
				}
			}
		}
		for _, path := range files {
			if len(p.visited) >= 256 {
				p.limitWarning()
				break
			}
			if info, err := os.Stat(path); err == nil && !info.Mode().IsRegular() {
				continue
			}
			sub, err := p.read(path, 0)
			if err != nil {
				lastErr = err
				p.plan.Warnings = append(p.plan.Warnings, err.Error())
				continue
			}
			nodes = append(nodes, sub...)
		}
	}
	if len(nodes) == 0 && lastErr != nil {
		return nil, lastErr
	}
	return p.convert(nodes)
}

type pool struct {
	members  []model.Upstream
	warnings []string
}

func parsePool(nodes []directive) pool {
	var group pool
	var unix, backup, invalid bool
	for _, d := range nodes {
		if d.name != "server" || len(d.args) == 0 || slices.Contains(d.args, "down") {
			continue
		}
		if strings.HasPrefix(d.args[0], "unix:") {
			unix = true
			continue
		}
		if slices.Contains(d.args, "backup") {
			backup = true
			continue
		}
		addr, err := url.Parse("http://" + d.args[0])
		if err != nil || addr.Hostname() == "" || addr.Host != d.args[0] || strings.Contains(addr.Host, "$") || addr.Port() != "" && listenPort(addr.Port()) == 0 {
			invalid = true
			continue
		}
		weight := 1
		for _, v := range d.args[1:] {
			if raw, ok := strings.CutPrefix(v, "weight="); ok {
				if n, err := strconv.Atoi(raw); err == nil && n > 0 {
					weight = n
				}
			}
		}
		group.members = append(group.members, model.Upstream{URL: d.args[0], Weight: weight})
	}
	if invalid {
		group.warnings = append(group.warnings, "已忽略无效或动态 upstream 地址")
	}
	if unix {
		group.warnings = append(group.warnings, "已忽略 unix: 套接字上游")
	}
	if backup {
		group.warnings = append(group.warnings, "已忽略 backup 备用上游，请手动确认故障切换策略")
	}
	return group
}

func (p *parser) convert(nodes []directive) (*ImportPlan, error) {
	var servers []directive
	var collect func([]directive)
	collect = func(nodes []directive) {
		for _, d := range nodes {
			if d.body == nil {
				continue
			}
			switch d.name {
			case "http":
				collect(d.body)
			case "server":
				servers = append(servers, d)
			case "upstream":
				p.pools[strings.ToLower(d.arg(0))] = parsePool(d.body)
			}
		}
	}
	collect(nodes)
	redirects := make([]bool, len(servers))
	https := map[string][]int{}
	for i, d := range servers {
		c, redirect := p.server(d)
		if p.remaining < 0 || p.remainingBytes < 0 {
			return nil, fmt.Errorf("展开的上游数量过多")
		}
		if c.Site.TLSEnabled {
			for _, domain := range c.Site.Domains {
				https[domain] = append(https[domain], i)
			}
		}
		redirects[i] = redirect
		p.plan.Candidates = append(p.plan.Candidates, c)
	}
	all := p.plan.Candidates
	for i, c := range all {
		if !redirects[i] {
			continue
		}
		merged := false
		for _, domain := range c.Site.Domains {
			matches, found := https[domain]
			merged = merged || found
			for _, j := range matches {
				all[j].RedirectMerged = true
				all[j].Site.ForceHTTPS = true
			}
			if found {
				https[domain] = nil
			}
		}
		if !merged {
			all[i].Warnings = append(all[i].Warnings, "纯跳转站点，未找到对应 HTTPS server 块")
			redirects[i] = false
		}
	}
	p.plan.Candidates = all[:0]
	for i, c := range all {
		if !redirects[i] {
			p.plan.Candidates = append(p.plan.Candidates, c)
		}
	}
	return &p.plan, nil
}

type routes struct {
	target                                    string
	primary, split, redirect, static, fastcgi bool
	skipped                                   map[string]bool
}

func (r *routes) scan(nodes []directive, root bool) {
	for _, d := range nodes {
		switch d.name {
		case "location":
			r.scan(d.body, d.arg(0) == "/" || d.arg(0) == "=" && d.arg(1) == "/")
		case "if":
			r.scan(d.body, root)
		case "proxy_pass":
			target := d.arg(0)
			if r.target != "" && r.target != target {
				r.split = true
			}
			if r.target == "" || root && !r.primary {
				r.target = target
				r.primary = root
			}
		case "root", "alias", "try_files":
			r.static = true
		case "fastcgi_pass", "uwsgi_pass", "scgi_pass":
			r.fastcgi = true
		case "return":
			if (d.arg(0) == "301" || d.arg(0) == "308") && strings.HasPrefix(d.arg(1), "https://") {
				r.redirect = true
			}
		case "rewrite":
			if strings.HasPrefix(d.arg(1), "https://") && d.arg(2) == "permanent" {
				r.redirect = true
			} else {
				r.skipped[d.name] = true
			}
		case "sub_filter", "auth_basic":
			r.skipped[d.name] = true
		}
	}
}

func listenPort(addr string) int {
	if _, port, err := net.SplitHostPort(addr); err == nil {
		addr = port
	}
	n, err := strconv.Atoi(addr)
	if err != nil || n < 1 || n > 65535 {
		return 0
	}
	return n
}

func (p *parser) server(block directive) (ImportCandidate, bool) {
	c := ImportCandidate{ID: model.NewID("nginx"), SourceFile: block.file, Supported: true}
	s := &c.Site
	*s = model.Site{Domains: []string{}, Name: "Nginx", Mode: p.opts.DefaultMode, Enabled: p.opts.DefaultEnabled, NodeID: p.opts.NodeID, ListenPort: 80, CertStatus: "none",
		Engines: model.Engines{Coraza: true, Semantic: true, CC: true}, WaitingRoom: model.DefaultWaitingRoom(), DynamicEncrypt: model.DefaultDynamicEncrypt()}
	warn := func(msg string) { c.Warnings = append(c.Warnings, msg) }
	var cert, key string
	var hasListen, hasServerName, hasCatchAll bool
	seen := map[string]bool{}
	for _, d := range block.body {
		switch d.name {
		case "ssl_certificate":
			cert = p.resolve(d.file, d.arg(0))
		case "ssl_certificate_key":
			key = p.resolve(d.file, d.arg(0))
		case "server_name":
			hasServerName = true
			for _, name := range d.args {
				name = strings.ToLower(name)
				if name == "" || name == "_" {
					hasCatchAll = true
					continue
				}
				if seen[name] {
					continue
				}
				seen[name] = true
				if strings.HasPrefix(name, ".") || strings.ContainsAny(name, "~$ /\\?#@:;\t\r\n") || strings.Contains(strings.TrimPrefix(name, "*."), "*") || name == "*." || len(name) > 253 {
					warn("已忽略不支持的正则、通配符或无效 server_name: " + name)
					continue
				}
				s.Domains = append(s.Domains, name)
			}
		}
	}
	if len(s.Domains) > 0 {
		s.Name = s.Domains[0]
	} else if hasCatchAll || !hasServerName {
		s.Domains = []string{"*"}
		s.Name = "默认站点 (*)"
		warn("原配置未指定具体域名（如 server_name _），已映射为通配兜底域名 *，建议导入后按需改为具体域名")
	} else {
		c.Supported = false
		warn("缺少有效 server_name 域名")
	}
	ports := map[int]bool{}
	for _, d := range block.body {
		if d.name != "listen" {
			continue
		}
		hasListen = true
		port := listenPort(d.arg(0))
		if port == 0 {
			warn("无法解析 listen 地址: " + d.arg(0))
			continue
		}
		ssl := slices.Contains(d.args, "ssl") || port == 443 && cert != ""
		s.HTTP3Enabled = s.HTTP3Enabled || slices.Contains(d.args, "quic") || slices.Contains(d.args, "http3")
		if len(ports) == 0 || ssl && (!s.TLSEnabled || port == 443) {
			s.ListenPort = port
		}
		s.TLSEnabled = s.TLSEnabled || ssl
		ports[port] = true
	}
	if hasListen && len(ports) == 0 {
		c.Supported = false
	}
	if len(ports) > 1 {
		warn(fmt.Sprintf("存在多个监听端口，仅导入端口 %d", s.ListenPort))
	}
	r := routes{skipped: map[string]bool{}}
	r.scan(block.body, false)
	if s.TLSEnabled {
		s.HTTPSPort = s.ListenPort
		s.ForceHTTPS = r.redirect
		p.certificate(&c, cert, key)
	}
	if r.fastcgi {
		warn("检测到 fastcgi_pass/PHP 后端，墨关不支持 FastCGI，建议保留本机 Nginx 走方案 A")
	}
	if r.split {
		warn("包含多个不同后端的 location 分流路径（如 /api 等），墨关按域名级转发，已选用主路径，请确认或保留 Nginx 做路径分流")
	}
	for _, name := range []string{"rewrite", "sub_filter", "auth_basic"} {
		if r.skipped[name] {
			warn("已跳过 Nginx 专用指令 " + name + "，请手动确认")
		}
	}
	if r.target == "" {
		c.Supported = false
		if r.static && !r.fastcgi {
			warn("纯静态目录站点，墨关不直接托管静态文件，建议保留本机 Nginx 走方案 A")
		} else if !r.fastcgi && !r.redirect {
			warn("未找到 proxy_pass 上游")
		}
	} else {
		p.resolveTarget(&c, r.target)
		if len(s.Upstreams) == 0 {
			c.Supported = false
		}
	}
	model.NormalizeSite(s)
	c.Recommended = c.Supported && len(s.Domains) > 0 && s.Upstream != ""
	return c, !s.TLSEnabled && r.redirect && r.target == ""
}

func (p *parser) certificate(c *ImportCandidate, cert, key string) {
	if p.opts.ReadFile != nil && p.opts.IncludeCerts && cert != "" && key != "" {
		pem, e1 := p.opts.ReadFile(cert)
		private, e2 := p.opts.ReadFile(key)
		if e1 == nil && e2 == nil {
			if _, err := tls.X509KeyPair(pem, private); err == nil {
				c.CertImported = true
				c.Site.CertPEM = string(pem)
				c.Site.KeyPEM = string(private)
				return
			}
		}
	}
	c.Site.AutoTLS = true
	c.Warnings = append(c.Warnings, "未导入本地证书文件，已设为自动证书（ACME）模式，导入后可改为手动上传证书")
}

func (p *parser) resolveTarget(c *ImportCandidate, target string) {
	for _, suffix := range []string{"$request_uri", "${request_uri}", "$uri", "${uri}"} {
		target = strings.TrimSuffix(target, suffix)
	}
	if i := strings.IndexByte(target, '$'); i >= 0 {
		_, rest, _ := strings.Cut(target[:i], "://")
		if !strings.ContainsAny(rest, "/?") {
			c.Warnings = append(c.Warnings, "proxy_pass 包含动态主机变量，无法确定上游")
			return
		}
		target = strings.TrimSuffix(target[:i], "?")
		c.Warnings = append(c.Warnings, "已忽略 proxy_pass 路径中的变量")
	}
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" || u.Scheme != "http" && u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.Host == "unix:" || u.Port() != "" && listenPort(u.Port()) == 0 {
		c.Warnings = append(c.Warnings, "无法解析 proxy_pass，仅支持 HTTP(S) 上游")
		return
	}
	group, ok := p.pools[strings.ToLower(u.Host)]
	if !ok {
		c.Site.Upstreams = []model.Upstream{{URL: target, Weight: 1}}
		return
	}
	c.Warnings = append(c.Warnings, group.warnings...)
	if len(group.members) == 0 {
		c.Warnings = append(c.Warnings, "upstream 没有可用的后端")
		return
	}
	// Bound expansion of shared pools referenced by many pasted servers.
	p.remaining -= len(group.members)
	if p.remaining < 0 || p.remainingBytes < 0 {
		return
	}
	for _, member := range group.members {
		p.remainingBytes -= len(target) + len(member.URL)
		if p.remainingBytes < 0 {
			return
		}
		u.Host = member.URL
		member.URL = u.String()
		c.Site.Upstreams = append(c.Site.Upstreams, member)
	}
}
