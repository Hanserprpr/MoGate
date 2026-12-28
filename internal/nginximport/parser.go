// Package nginximport converts HTTP proxy and static hosting configurations into MoGate sites.
package nginximport

import (
	"crypto/tls"
	"encoding/json"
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

// DirectiveReport deliberately excludes argument values and private keys.
type DirectiveReport struct {
	Scope     string `json:"scope"`
	Line      int    `json:"line"`
	File      string `json:"file,omitempty"`
	Directive string `json:"directive"`
	Status    string `json:"status"` // converted / changed / skipped / unsupported
	Detail    string `json:"detail,omitempty"`
}

type ImportCandidate struct {
	rejections    int
	Report        []DirectiveReport `json:"report,omitempty"`
	manual        bool
	reportedPools map[string]bool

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
	Report       []DirectiveReport `json:"report,omitempty"`
	ScannedFiles []string          `json:"scanned_files"`
	Warnings     []string          `json:"warnings,omitempty"`
	Candidates   []ImportCandidate `json:"candidates"`
}

type directive struct {
	generated  bool
	line       int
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
			case '\\', '"', '\'':
			default:
				// Preserve PCRE escapes such as \\. and \\d for RE2.
				word.WriteByte('\\')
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

func (l *lexer) block(file string, depth int, inMap bool) ([]directive, error) {
	if depth > 128 {
		return nil, fmt.Errorf("配置块嵌套过深")
	}
	out := []directive{}
	var words []string
	var startLine int
	for {
		w, k, err := l.next()
		if err != nil {
			return nil, err
		}
		switch k {
		case 0:
			if len(words) == 0 {
				startLine = l.line
			}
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
			if len(words) == 0 || words[0] == "" && !inMap {
				return nil, fmt.Errorf("缺少指令名称")
			}
			d := directive{line: startLine, name: words[0], file: file, args: words[1:]}
			words = nil
			if k == '{' {
				d.body, err = l.block(file, depth+1, d.name == "map")
				if err != nil {
					return nil, err
				}
			}
			out = append(out, d)
		}
	}
}

type parser struct {
	opts                     ParseOptions
	plan                     ImportPlan
	visited                  map[string]bool
	sources                  map[string]string
	sourceBytes, sourcesLeft int
	active                   map[string]bool
	pools                    map[string]pool
	remaining                int
	remainingBytes           int
}

func newParser(opts ParseOptions) *parser {
	if opts.DefaultMode == "" {
		opts.DefaultMode = "observe"
	}
	return &parser{
		opts: opts, plan: ImportPlan{ScannedFiles: []string{}, Candidates: []ImportCandidate{}},
		visited: map[string]bool{}, active: map[string]bool{}, pools: map[string]pool{},
		remaining: 100000, remainingBytes: 32 << 20,
		sources: map[string]string{}, sourceBytes: 16 << 20, sourcesLeft: 4096,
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
	p.sourceBytes -= len(config)
	p.sourcesLeft--
	if p.sourceBytes < 0 || p.sourcesLeft < 0 {
		return nil, fmt.Errorf("配置展开超过 16 MiB 或 4096 次引用限制")
	}
	l := lexer{text: strings.TrimPrefix(config, "\ufeff"), line: 1}
	if panelVerificationFile(file, l.text) {
		return []directive{{name: "set_by_lua_block", generated: true, file: file, line: 1}}, nil
	}
	nodes, err := l.block(file, 0, false)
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
			if (d.name == "ssl_certificate" || d.name == "ssl_certificate_key") && d.arg(0) != "" {
				d.args[0] = p.resolve(d.file, d.arg(0))
			}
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
			// A missing include inside a server/location could otherwise
			// silently turn a restricted location into a public directory.
			out = append(out, d)
			continue
		}
		if depth >= 8 || d.arg(0) == "" {
			p.plan.Warnings = append(p.plan.Warnings, "忽略空路径或超过 8 层的 include")
			out = append(out, d)
			continue
		}
		pattern := p.resolve(d.file, d.arg(0))
		paths, err := matchFiles(pattern)
		if err != nil || len(paths) == 0 {
			if err != nil || !strings.ContainsAny(pattern, "*?[") {
				p.plan.Warnings = append(p.plan.Warnings, "include 未匹配文件: "+pattern)
				out = append(out, d)
			}
			continue
		}
		for _, path := range paths {
			if len(p.visited) >= 256 {
				p.limitWarning()
				out = append(out, d)
				break
			}
			sub, err := p.read(path, depth+1)
			if err != nil {
				p.plan.Warnings = append(p.plan.Warnings, err.Error())
				out = append(out, d)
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
	if depth == 0 && p.visited[key] {
		return nil, nil
	}
	p.active[key] = true
	defer delete(p.active, key)
	// Reuse the bytes of a shared snippet but expand it at each reference.
	// Deduplication applies only to top-level discovery paths.
	if source, ok := p.sources[key]; ok {
		return p.parse(source, path, depth)
	}
	if p.visited[key] {
		return nil, fmt.Errorf("无法展开此前读取失败的 include: %s", path)
	}
	p.visited[key] = true
	data, err := p.opts.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return nil, fmt.Errorf("无权读取 %s（非 root 服务账号无法访问私有目录；如含站点或回源规则，请改用 sudo mogate-ctl import-nginx 或手动核对）", path)
		}
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	p.plan.ScannedFiles = append(p.plan.ScannedFiles, path)
	if len(data) > p.sourceBytes {
		return nil, fmt.Errorf("配置展开超过 16 MiB 限制")
	}
	p.sources[key] = string(data)
	return p.parse(p.sources[key], path, depth)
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
				// A site disabled by linking to /dev/null contributes no directives.
				// Verify the device identity without ever opening a special file.
				if info.Mode()&os.ModeCharDevice != 0 {
					if null, err := os.Stat(os.DevNull); err == nil && os.SameFile(info, null) {
						return nil, nil
					}
				}
				return nil, fmt.Errorf("忽略非常规文件")
			}
			if info.Size() > 16<<20 {
				return nil, fmt.Errorf("配置文件超过 16 MiB 限制")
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
			base := p.opts.BaseDir
			if base == "" {
				p.opts.BaseDir = configPrefix(path)
			}
			sub, err := p.read(path, 0)
			p.opts.BaseDir = base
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
	strategy string
	members  []model.Upstream
	warnings []string
	report   []DirectiveReport
	manual   bool
}

func parsePool(block directive) pool {
	var group pool
	scope := "upstream " + block.arg(0)
	if len(scope) > 256 {
		scope = scope[:256] + "…"
	}
	record := func(d directive, status, detail string) {
		group.report = append(group.report, report(d, scope, status, detail))
		if status == "skipped" {
			group.manual = true
		}
		if detail != "" && !slices.Contains(group.warnings, detail) {
			group.warnings = append(group.warnings, detail)
		}
	}
	for _, d := range block.body {
		switch d.name {
		case "ip_hash", "least_conn":
			group.strategy = d.name
			record(d, "converted", "")
			continue
		case "keepalive", "keepalive_requests", "keepalive_timeout", "zone":
			record(d, "changed", "连接池和共享状态使用墨关默认策略")
			continue
		case "server":
		default:
			record(d, "skipped", "包含未转换的 upstream 指令，请核对原负载均衡策略")
			continue
		}
		if slices.Contains(d.args, "down") {
			record(d, "changed", "未添加已标记 down 的后端")
			continue
		}
		if strings.HasPrefix(d.arg(0), "unix:") {
			record(d, "skipped", "已忽略 unix: 套接字上游")
			continue
		}
		addr, err := url.Parse("http://" + d.arg(0))
		if err != nil || addr.Hostname() == "" || addr.Host != d.arg(0) || strings.Contains(addr.Host, "$") || addr.Port() != "" && listenPort(addr.Port()) == 0 {
			record(d, "skipped", "已忽略无效或动态 upstream 地址")
			continue
		}
		member := model.Upstream{URL: d.arg(0), Weight: 1}
		status, detail := "converted", ""
		for _, v := range d.args[1:] {
			if v == "backup" {
				member.Backup = true
				if status == "converted" {
					status, detail = "changed", "已保留 backup 备用上游，请核对健康检查与重试策略"
				}
				continue
			}
			if raw, ok := strings.CutPrefix(v, "weight="); ok {
				if n, err := strconv.Atoi(raw); err == nil && n > 0 {
					member.Weight = n
					continue
				}
			}
			status, detail = "skipped", "保留有效地址与权重，节点的其他参数需人工确认"
		}
		record(d, status, detail)
		group.members = append(group.members, member)
	}
	return group
}

// Account for report text, copied HTTP defaults and stream maps in
// addition to the expansion budget for shared groups of origins.
func (p *parser) appendCandidate(c ImportCandidate) error {
	size, err := json.Marshal(c)
	if err != nil {
		return err
	}
	p.remaining -= 1 + len(c.Report)
	p.remainingBytes -= len(size)
	if p.remaining < 0 || p.remainingBytes < 0 {
		return fmt.Errorf("展开的路径或上游配置过大")
	}
	p.plan.Candidates = append(p.plan.Candidates, c)
	return nil
}

func (p *parser) convert(nodes []directive) (*ImportPlan, error) {
	type serverBlock struct {
		directive
		defaults content
	}
	var servers []serverBlock
	var streams []directive
	httpDefaults := func(nodes []directive) content {
		common := ImportCandidate{Supported: true}
		inherited := common.readContent(nodes, content{}, httpScope, "http")
		inherited.report = common.Report
		inherited.manual = common.manual
		for _, warning := range common.Warnings {
			p.plan.Warnings = append(p.plan.Warnings, "http 块："+warning)
		}
		inherited.unsupported = !common.Supported
		return inherited
	}
	var collect func([]directive, content)
	collect = func(nodes []directive, defaults content) {
		for _, d := range nodes {
			if d.body == nil {
				continue
			}
			switch d.name {
			case "http":
				collect(d.body, httpDefaults(d.body))
			case "stream":
				streams = append(streams, d)
			case "server":
				if parts := splitPanel(d); len(parts) > 0 {
					for _, part := range parts {
						servers = append(servers, serverBlock{part, defaults})
					}
				} else {
					servers = append(servers, serverBlock{d, defaults})
				}
			case "upstream":
				p.pools[strings.ToLower(d.arg(0))] = parsePool(d)
			}
		}
	}
	// conf.d snippets are in the implicit http context of the including
	// file. A sibling map/log_format must also apply when pasted by itself.
	var root content
	if slices.ContainsFunc(nodes, func(d directive) bool { return d.name == "server" && d.body != nil }) {
		var shared []directive
		for _, d := range nodes {
			switch d.name {
			case "http", "stream", "events", "mail", "user", "pid", "worker_processes", "daemon", "worker_rlimit_nofile", "load_module":
				continue
			}
			shared = append(shared, d)
		}
		root = httpDefaults(shared)
	}
	collect(nodes, root)
	// A merged listener must not widen the redirect to other Host names.
	// Keep independent redirects when name sets, ports or policies differ.
	https := map[string][]int{}
	domainKey := func(site model.Site) string {
		names := slices.Clone(site.Domains)
		slices.Sort(names)
		return strings.Join(names, "\x00") + "\x00\x00" + strings.Join(site.ListenAddresses, "\x00")
	}
	var redirects []int
	for i, d := range servers {
		c, redirect := p.server(d.directive, d.defaults)
		if err := p.appendCandidate(c); err != nil {
			return nil, err
		}
		if c.Site.TLSEnabled && c.Site.ListenPort == 443 && c.Supported {
			key := domainKey(c.Site)
			https[key] = append(https[key], i)
		}
		if redirect && c.Supported && !c.manual {
			redirects = append(redirects, i)
		}
	}
	all := p.plan.Candidates
	merged := make(map[int]bool)
	for _, i := range redirects {
		c := all[i]
		targets := https[domainKey(c.Site)]
		if len(targets) != 1 || c.Site.Web != nil || c.Site.ListenPort == 443 {
			all[i].Warnings = append(all[i].Warnings, "保留独立 HTTPS 跳转，请确认目标端口和域名已提供 HTTPS 服务")
			continue
		}
		target := &all[targets[0]]
		if target.Site.Web == nil {
			target.Site.Web = new(model.WebConfig)
		}
		if target.Site.Web.RedirectPort != 0 {
			all[i].manual = true
			all[i].Recommended = false
			all[i].Warnings = append(all[i].Warnings, "HTTPS 已有 HTTP 入口，保留独立跳转以供核对")
			continue
		}
		target.RedirectMerged = true
		target.Site.ForceHTTPS = true
		target.Site.Web.RedirectPort = c.Site.ListenPort
		target.Site.Web.RedirectCode = c.Site.Routes[0].Redirect.Code
		target.Report = append(target.Report, c.Report...)
		target.Report = append(target.Report, report(servers[i].directive, "server", "changed", fmt.Sprintf("合并 HTTP %d 到 HTTPS 443，保留 %d 跳转", c.Site.ListenPort, target.Site.Web.RedirectCode)))
		merged[i] = true
	}
	p.plan.Candidates = all[:0]
	for i, c := range all {
		if !merged[i] {
			p.plan.Candidates = append(p.plan.Candidates, c)
		}
	}
	for _, block := range streams {
		if err := p.convertStream(block); err != nil {
			return nil, err
		}
	}
	for i := range p.plan.Candidates {
		c := &p.plan.Candidates[i]
		if !c.Recommended {
			c.Site.Enabled = false
			if c.Supported {
				c.Site.ImportReview = reviewNotes(c)
			}
		}
	}
	return &p.plan, nil
}

// Carry actionable diagnostics through storage, without copying raw argument
// values, certificate material or the full conversion report into a site.
func reviewNotes(c *ImportCandidate) []string {
	var notes []string
	// A panel may declare dozens of shared Lua dictionaries. Preserve the
	// site-specific decisions and proxy trust warnings in limited draft space.
	seen := map[string]bool{}
	for _, shared := range []bool{false, true} {
		for _, row := range c.Report {
			if (row.Scope == "http" && row.Directive != "set_real_ip_from") != shared {
				continue
			}
			if row.Status != "skipped" && !(row.Status == "changed" && strings.Contains(row.Detail, "手动核对")) {
				continue
			}
			if shared && seen[row.Detail] {
				continue
			}
			if len(notes) == 16 {
				return append(notes, "还有其他指令需要核对，请查看完整导入预览")
			}
			notes = append(notes, fmt.Sprintf("%s:%d %s · %s", filepath.Base(row.File), row.Line, row.Directive, row.Detail))
			if shared {
				seen[row.Detail] = true
			}
		}
	}
	if len(notes) == 0 {
		notes = append(notes, "请对照导入预览核对监听、路径和上游配置")
	}
	return notes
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

func (p *parser) server(block directive, defaults content) (ImportCandidate, bool) {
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
			cert = d.arg(0)
		case "ssl_certificate_key":
			key = d.arg(0)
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
	ports := make(map[int]*listenGroup)
	var httpPort int
	for _, d := range block.body {
		if d.name != "listen" {
			continue
		}
		hasListen = true
		address, port, err := listenAddress(d)
		if err != nil {
			// readContent records the source line and rejects the candidate.
			continue
		}
		quic := slices.Contains(d.args, "quic") || slices.Contains(d.args, "http3")
		ssl := slices.Contains(d.args, "ssl") || port == 443 && cert != "" || quic
		group := ports[port]
		if group == nil {
			group = &listenGroup{}
		}
		switch {
		case quic:
			group.quic = append(group.quic, address)
		case ssl:
			group.tls = append(group.tls, address)
		default:
			httpPort = port
			group.plain = append(group.plain, address)
		}
		if len(ports) == 0 || ssl && (!s.TLSEnabled || port == 443) {
			s.ListenPort = port
		}
		s.TLSEnabled = s.TLSEnabled || ssl
		ports[port] = group
	}
	if hasListen && len(ports) == 0 {
		c.Supported = false
	}
	if !hasListen {
		s.ListenAddresses = []string{"0.0.0.0"}
	}
	var redirectAddresses []string
	for port, group := range ports {
		addresses, err := group.addresses()
		if err != nil {
			c.reject(err.Error())
			continue
		}
		if port == s.ListenPort {
			s.ListenAddresses = addresses
			s.HTTP3Enabled = len(group.quic) > 0
		} else if port == httpPort {
			redirectAddresses = addresses
		}
	}
	var panelCode int
	if s.TLSEnabled && s.ListenPort == 443 {
		http := ports[80]
		merge := http != nil && len(http.plain) > 0 && slices.Equal(http.plain, s.ListenAddresses)
		block.body, panelCode = c.panelHTTPS(block.body, merge)
	}
	redirect, redirectOnly := p.convertRoutes(&c, block.body, defaults)
	if panelCode != 0 {
		if s.Web == nil {
			s.Web = new(model.WebConfig)
		}
		s.Web.RedirectPort, s.Web.RedirectCode = 80, panelCode
		c.RedirectMerged, redirect = true, true
	} else if len(ports) == 2 && redirect && s.TLSEnabled && httpPort != 0 && httpPort != s.ListenPort && s.Web != nil && slices.Equal(redirectAddresses, s.ListenAddresses) {
		s.Web.RedirectPort = httpPort
		c.RedirectMerged = true
	}
	if len(ports) > 1 {
		var omitted []int
		for port := range ports {
			if port != s.ListenPort && !(c.RedirectMerged && port == s.Web.RedirectPort) {
				omitted = append(omitted, port)
			}
		}
		if len(omitted) > 0 {
			slices.Sort(omitted)
			var names []string
			for _, port := range omitted {
				names = append(names, strconv.Itoa(port))
			}
			c.review(block, "server", "存在多个监听端口，未导入端口 "+strings.Join(names, "、")+"，请手动核对")
		}
	}
	if s.TLSEnabled {
		s.HTTPSPort = s.ListenPort
		s.ForceHTTPS = redirect
		p.certificate(&c, cert, key)
	}
	model.NormalizeSite(s)
	if err := model.ValidateRoutes(s.Routes); err != nil {
		c.reject("路径分流配置无效：" + err.Error())
	}
	if err := model.ValidateErrorTargets(s.Web, s.Routes); err != nil {
		c.reject(err.Error())
	}
	c.Recommended = c.Supported && !c.manual && len(s.Domains) > 0 && (s.Upstream != "" || len(s.Routes) > 0 || s.Web != nil && len(s.Web.Rewrites) > 0)
	return c, !s.TLSEnabled && redirectOnly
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

func (p *parser) resolveTarget(c *ImportCandidate, route *model.PathRoute, target string) {
	// A literal URI replaces the matching location. A request_uri suffix
	// explicitly appends the original request path, so keep the prefix.
	keep := false
	for _, suffix := range []string{"$request_uri", "${request_uri}", "$uri", "${uri}"} {
		if prefix, ok := strings.CutSuffix(target, suffix); ok {
			target, keep = prefix, true
			if suffix == "$uri" || suffix == "${uri}" {
				c.Warnings = append(c.Warnings, "proxy_pass 使用 $uri，墨关会保留原请求的查询参数，请核对")
			}
			break
		}
	}
	if strings.Contains(target, "$") {
		c.reject("proxy_pass 包含不支持的动态变量，无法确定上游或路径")
		return
	}
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" || u.Scheme != "http" && u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.Host == "unix:" || u.Port() != "" && listenPort(u.Port()) == 0 {
		c.reject("无法解析 proxy_pass，仅支持 HTTP(S) 上游")
		return
	}
	if u.RawQuery != "" || u.ForceQuery {
		c.reject("不支持含固定查询参数的 proxy_pass，请手动核对参数替换方式")
		return
	}
	route.StripPrefix = !keep && u.Path != ""
	group, ok := p.pools[strings.ToLower(u.Host)]
	if !ok {
		route.Upstreams = []model.Upstream{{URL: target, Weight: 1}}
		return
	}
	if group.strategy != "" {
		if c.Site.LBStrategy != "" && c.Site.LBStrategy != group.strategy {
			c.reject("多组 upstream 使用不同负载均衡策略，请分别配置")
			return
		}
		c.Site.LBStrategy = group.strategy
	}
	name := strings.ToLower(u.Host)
	if !c.reportedPools[name] {
		if c.reportedPools == nil {
			c.reportedPools = make(map[string]bool)
		}
		c.reportedPools[name] = true
		c.Report = append(c.Report, group.report...)
		c.Warnings = append(c.Warnings, group.warnings...)
		c.manual = c.manual || group.manual
	}
	if len(group.members) == 0 {
		c.reject("upstream 没有可用的后端")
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
		route.Upstreams = append(route.Upstreams, member)
	}
}
