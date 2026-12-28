package nginximport

import (
	"maps"
	"net"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"mogate/internal/model"
)

func (c *ImportCandidate) reject(message string) {
	c.Supported = false
	c.rejections++
	c.Warnings = append(c.Warnings, message)
}

func report(d directive, scope, status, detail string) DirectiveReport {
	if d.generated && d.name == "auth_request_url" {
		d.name = "auth_request"
	}
	return DirectiveReport{File: d.file, Line: d.line, Scope: scope, Directive: d.name, Status: status, Detail: detail}
}

type contentScope int

const (
	httpScope contentScope = iota
	serverScope
	locationScope
)

type content struct {
	assigned                   map[string]bool
	localTrust                 bool
	status                     int
	statusBody                 string
	format                     responseFormat
	unsupported, manual        bool
	report                     []DirectiveReport
	root, index, target        string
	indexes, tryFiles          []string
	alias, redirect, autoIndex bool
	cacheSeconds               int
	web                        model.WebConfig
	app                        model.AppGateway
	redirectTo                 *model.Redirect
	cacheDefaults              model.ProxyCache
	cacheEnabled, cacheChanged bool
	retryOff, triesSet         bool
	inheritedCompression       *model.Compression
	formats                    map[string]string
	errorDirectives            []directive
	errorRows                  []int
}

const sameHostHTTPS = "https://$host$request_uri"

func httpsRedirect(d directive) int {
	if d.arg(1) != sameHostHTTPS {
		return 0
	}
	switch d.name {
	case "return":
		if code, err := strconv.Atoi(d.arg(0)); err == nil && len(d.args) == 2 && model.ValidRedirect(code) {
			return code
		}
	case "rewrite":
		if d.arg(0) == "^" && d.arg(2) == "permanent" {
			return 301
		}
	}
	return 0
}

func (c *ImportCandidate) readContent(nodes []directive, parent content, scope contentScope, label string) content {
	v := content{root: parent.root, index: parent.index, indexes: parent.indexes, cacheSeconds: parent.cacheSeconds, autoIndex: parent.autoIndex}
	v.cacheDefaults, v.cacheEnabled, v.formats = parent.cacheDefaults, parent.cacheEnabled, parent.formats
	v.format = parent.format
	v.inheritedCompression = parent.web.Compression
	v.assigned = parent.assigned
	v.retryOff, v.triesSet = parent.retryOff, parent.triesSet
	if scope == httpScope {
		v.formats = make(map[string]string)
		for _, d := range nodes {
			if d.name == "log_format" {
				if format, ok := importLogFormat(d); ok {
					v.formats[d.arg(0)] = format
				}
			}
		}
	}
	if scope == serverScope {
		v.web = *parent.web.Clone()
		c.Report = append(c.Report, parent.report...)
		c.manual = c.manual || parent.manual
	}
	// Nginx inherits each header directive group only if that directive
	// is absent at the child level. proxy_hide_header is independent.
	added := func(h model.HeaderRule) bool { return h.Op == "add" }
	ownNames := false
	inheritedRequest := len(parent.web.RequestHeaders) != 0
	inheritedResponse := slices.ContainsFunc(parent.web.ResponseHeaders, added)
	for _, d := range nodes {
		if d.name == "server" || d.name == "upstream" || d.name == "location" && scope != locationScope {
			continue
		}
		shadowed := false
		switch {
		case d.name == "proxy_set_header" && inheritedRequest:
			shadowed, inheritedRequest = true, false
			v.web.RequestHeaders = nil
		case d.name == "add_header" && inheritedResponse:
			shadowed, inheritedResponse = true, false
			v.web.ResponseHeaders = slices.DeleteFunc(v.web.ResponseHeaders, added)
		}
		beforeRules := len(v.web.Rewrites)
		status, detail := v.directive(d, scope)
		if scope == serverScope && d.name == "http3" && len(d.args) == 1 && d.body == nil {
			if d.arg(0) == "off" {
				c.Site.HTTP3Enabled = false
				status, detail = "converted", "已停用 HTTP/3"
			} else if d.arg(0) == "on" && c.Site.HTTP3Enabled {
				status, detail = "converted", "按 QUIC 监听启用 HTTP/3"
			}
		}
		if rules := v.web.Rewrites; len(rules) > beforeRules && len(rules[len(rules)-1].Set) != 0 {
			if !ownNames {
				v.assigned = make(map[string]bool, len(parent.assigned)+1)
				maps.Copy(v.assigned, parent.assigned)
				ownNames = true
			}
			for _, set := range rules[len(rules)-1].Set {
				v.assigned[set.Name] = true
			}
		}
		if shadowed && scope == locationScope && status != "unsupported" {
			// A native path policy runs after the site policy. It cannot
			// reset a header group for this location alone.
			c.manual = true
			status = "changed"
			detail = strings.TrimSpace(detail + " " + label + " 设置了 " + d.name + "，Nginx 不继承上层同组指令。墨关会先执行站点标头规则，请手动核对。")
		}
		if d.name == "error_page" && status == "converted" {
			v.errorRows = append(v.errorRows, len(c.Report))
		}
		if status == "unsupported" {
			c.reject(detail)
		}
		if status == "skipped" || status == "changed" {
			if detail != "" {
				c.Warnings = append(c.Warnings, detail)
			}
			if status == "skipped" {
				c.manual = true
			}
		}
		c.Report = append(c.Report, report(d, label, status, detail))
	}
	// proxy_cache_valid and proxy_cache_key only describe a zone. They
	// must never activate caching without an effective proxy_cache zone.
	if v.cacheChanged {
		switch {
		case v.cacheEnabled && v.cacheDefaults.TTL > 0:
			v.web.Cache = new(v.cacheDefaults)
		case scope == locationScope && parent.cacheEnabled:
			v.web.Cache = new(model.ProxyCache)
		default:
			v.web.Cache = nil
		}
	}
	v.importErrors(c, parent, scope, label)
	if v.web.HTTP2 && scope == locationScope {
		if c.Site.Web == nil {
			c.Site.Web = new(model.WebConfig)
		}
		c.Site.Web.HTTP2 = true
	}
	return v
}

func (v *content) directive(d directive, scope contentScope) (string, string) {
	arg := d.arg(0)
	switch d.name {
	case "set_by_lua_block":
		if d.generated && scope == serverScope {
			return "skipped", "宝塔证书验证 Lua 未迁移，请手动核对 ACME 或本地证书"
		}
		return "unsupported", "无法自动迁移自定义 Lua 变量"
	case "set_real_ip_from", "real_ip_header", "real_ip_recursive":
		return v.realIPDirective(d, scope)
	case "listen", "server_name":
		if d.name == "listen" {
			if _, _, err := listenAddress(d); err != nil {
				return "unsupported", err.Error()
			}
		}
		if d.name == "listen" && (slices.Contains(d.args, "http2") || slices.Contains(d.args, "grpc")) {
			v.web.HTTP2 = true
		}
	case "ssl_certificate", "ssl_certificate_key":
		return "changed", "证书引用按站点证书模式处理，预览不显示私钥"
	case "include":
		if scope != httpScope {
			return "unsupported", "站点内的 include 未展开，请补齐引用的配置后再导入"
		}
		return "skipped", "http 块中有未展开的 include，请检查全局默认值"
	case "location":
		return "unsupported", "暂不支持嵌套 location，请展开为独立的路径规则"
	case "root", "alias":
		if len(d.args) != 1 || arg == "" || strings.Contains(arg, "$") {
			return "unsupported", "静态目录需要固定的绝对路径，不支持动态 " + d.name
		}
		v.root, v.alias = arg, d.name == "alias"
		if v.alias && scope != locationScope {
			return "unsupported", "alias 仅支持 location 内的目录映射"
		}
	case "index":
		if arg == "" || strings.Contains(strings.Join(d.args, " "), "$") {
			return "unsupported", "index 需要固定的首页文件名"
		}
		v.index, v.indexes = arg, d.args[1:]
	case "autoindex":
		if arg != "on" && arg != "off" {
			return "unsupported", "无效的 autoindex"
		}
		v.autoIndex = arg == "on"
		if v.autoIndex {
			return "changed", "目录列表不展示隐藏路径、脚本、符号链接及特殊文件"
		}
	case "try_files":
		if len(d.args) < 2 {
			return "unsupported", "无效的 try_files 指令"
		}
		v.tryFiles = d.args
	case "expires":
		seconds, ok := parseExpires(arg)
		if !ok || len(d.args) != 1 {
			return "skipped", "未转换 expires 缓存设置，请手动核对"
		}
		v.cacheSeconds = seconds
	case "proxy_pass", "grpc_pass":
		if len(d.args) != 1 || arg == "" || v.target != "" || v.app.Protocol != "" {
			return "unsupported", "无效或重复的 " + d.name
		}
		v.target = arg
		if d.name == "grpc_pass" {
			if !strings.HasPrefix(arg, "grpc://") && !strings.HasPrefix(arg, "grpcs://") {
				return "unsupported", "grpc_pass 需要固定的 grpc:// 或 grpcs:// 地址"
			}
			v.target = "http" + strings.TrimPrefix(arg, "grpc")
			v.web.HTTP2 = true
			return "changed", "gRPC 将使用 HTTP/2 转发，消息检查需在防护设置中单独开启"
		}
	case "set":
		set, ok := assignment(d)
		if !ok || scope == httpScope {
			return "unsupported", "set 需要站点或路径内的变量名和单个赋值模板"
		}
		v.web.Rewrites = append(v.web.Rewrites, model.Rewrite{Set: []model.RewriteAssignment{set}})
	case "return", "rewrite":
		if code := httpsRedirect(d); scope == serverScope && code != 0 {
			v.redirect = true
			v.web.RedirectCode = code
			break
		}
		if d.name == "return" {
			code, err := strconv.Atoi(arg)
			if err == nil && code >= 400 && code < 600 && len(d.args) <= 2 {
				if v.status != 0 || v.redirectTo != nil || strings.Contains(d.arg(1), "$") {
					return "unsupported", "错误响应只允许单个 return 和不含变量的固定正文"
				}
				v.statusBody = d.arg(1)
				v.status = code
				break
			}
			if err != nil || !model.ValidRedirect(code) || len(d.args) != 2 {
				return "unsupported", "return 仅支持 301、302、307、308 固定跳转或 4xx/5xx 固定响应"
			}
			if v.usesAssignment(d.arg(1)) {
				v.web.Rewrites = append(v.web.Rewrites, model.Rewrite{NginxReturn: true, Code: code, Replacement: d.arg(1), DropQuery: true})
				// A local route still requires a fallback. This return is unconditional.
				if scope == locationScope {
					v.status = 404
				}
				break
			}
			v.redirectTo = &model.Redirect{Code: code, Location: d.arg(1)}
		} else {
			return v.rewrite(d, nil)
		}
	case "if":
		if scope == httpScope {
			return "unsupported", "if 仅能在站点或路径内转换"
		}
		if scope == serverScope && len(d.body) == 1 && httpsRedirect(d.body[0]) != 0 && strings.Join(d.args, " ") == "($scheme = http)" {
			v.redirect = true
			v.web.RedirectCode = httpsRedirect(d.body[0])
			return "changed", "请核对 if 中的 HTTPS 跳转条件，墨关按站点启用跳转"
		}
		return v.conditional(d)
	case "fastcgi_pass", "uwsgi_pass", "scgi_pass":
		if v.target != "" || v.app.Protocol != "" || len(d.args) != 1 || strings.Contains(arg, "$") {
			return "unsupported", "应用协议不能重复或使用动态地址"
		}
		if _, _, err := net.SplitHostPort(arg); err != nil && !strings.HasPrefix(arg, "unix:/") {
			return "unsupported", "FastCGI / uWSGI / SCGI 需要主机:端口或 Unix 套接字，正则路径不能代替地址"
		}
		v.app.Protocol = strings.TrimSuffix(d.name, "_pass")
		v.app.Address = arg
	case "fastcgi_param", "scgi_param", "uwsgi_param":
		return v.appParam(d)
	case "fastcgi_index":
		if arg != "index.php" {
			return "unsupported", "fastcgi_index 请改用 index 和固定 PHP 入口"
		}
	case "proxy_intercept_errors":
		if len(d.args) != 1 || arg != "on" && arg != "off" {
			return "unsupported", "proxy_intercept_errors 只允许 on 或 off"
		}
		v.web.InterceptErrors = arg
	case "default_type", "charset", "charset_types":
		if arg == "" || d.name != "charset_types" && len(d.args) != 1 {
			return "unsupported", d.name + " 参数无效"
		}
		switch d.name {
		case "default_type":
			v.format.mediaType = strings.ToLower(arg)
		case "charset":
			v.format.charset = strings.ToLower(arg)
		case "charset_types":
			v.format.types = d.args
		}
		return "converted", "仅用于固定 return 正文"
	case "error_page":
		if len(d.args) < 2 {
			return "unsupported", "error_page 缺少路径或状态码"
		}
		v.errorDirectives = append(v.errorDirectives, d)
		return "converted", ""
	case "deny", "allow", "internal", "auth_request", "limit_except", "secure_link", "auth_basic", "proxy_pass_request_body", "satisfy", "ssl_verify_client", "ssl_client_certificate", "proxy_ssl_certificate", "proxy_ssl_certificate_key", "proxy_ssl_trusted_certificate":
		if arg == "off" && (d.name == "auth_basic" || d.name == "ssl_verify_client" || d.name == "auth_request") {
			return "changed", "请确认未依赖上层认证例外"
		}
		return "unsupported", "无法自动迁移 " + d.name + " 指令，请先核对访问控制、证书或转发规则"
	default:
		return v.options(d, scope)
	}
	return "converted", ""
}

func locationPath(d directive) (model.PathRoute, bool) {
	if d.body == nil || len(d.args) < 1 || len(d.args) > 2 {
		return model.PathRoute{}, false
	}
	mod, path := "", d.arg(0)
	if len(d.args) == 2 {
		mod, path = path, d.arg(1)
	} else {
		for _, prefix := range []string{"^~", "=", "~*", "~"} {
			if strings.HasPrefix(path, prefix) {
				mod, path = prefix, path[len(prefix):]
				break
			}
		}
	}
	r := model.PathRoute{Path: path, Exact: mod == "=", Priority: mod == "^~", Regex: mod == "~" || mod == "~*", IgnoreCase: mod == "~*"}
	ok := r.Regex || (mod == "" || r.Exact || r.Priority) && (strings.HasPrefix(path, "/") || strings.HasPrefix(path, "@")) && !strings.Contains(path, "$")
	return r, ok
}

func (p *parser) addRoute(c *ImportCandidate, r model.PathRoute, v content, local bool) {
	path := r.Path
	if local && !reflect.ValueOf(v.web.HTTPPolicy).IsZero() {
		r.Policy = &v.web.HTTPPolicy
	}
	switch {
	case v.status != 0:
		r.Status = v.status
		if v.statusBody != "" {
			r.StatusBody, r.StatusContentType = v.statusBody, v.format.contentType()
		}
	case v.redirectTo != nil:
		r.Redirect = v.redirectTo
	case v.app.Protocol != "":
		if v.alias {
			c.reject("应用网关无法自动转换 alias")
			return
		}
		if v.app.Protocol == "fastcgi" {
			if !model.ValidDocumentRoot(v.root) {
				c.reject("FastCGI 需要非根目录的脚本绝对目录")
				return
			}
			if len(v.tryFiles) > 0 && !(len(v.tryFiles) == 2 && v.tryFiles[0] == "$uri" && v.tryFiles[1] == "=404") {
				c.reject("FastCGI 的 try_files 需要手动核对")
				return
			}
			v.app.Root = v.root
		}
		r.App = &v.app
	case v.target != "":
		if v.alias || v.tryFiles != nil {
			c.reject(path + " 同时包含 proxy_pass 和 alias 或 try_files，无法自动分流")
			return
		}
		p.resolveTarget(c, &r, v.target)
		if len(r.Upstreams) == 0 {
			return
		}
		if path == "/" && !r.Exact && !r.Priority && !r.Regex && !r.StripPrefix && r.Policy == nil {
			c.Site.Upstreams = r.Upstreams
			return
		}
	default:
		if v.root == "" {
			c.reject(path + " 缺少静态目录或代理目标，请指定 root 或 alias")
			return
		}
		if v.alias && r.Exact && !strings.HasSuffix(v.root, "/") {
			c.reject(path + " 不支持单文件 alias，请使用目录映射")
			return
		}
		if v.alias && strings.HasSuffix(path, "/") != strings.HasSuffix(v.root, "/") {
			c.Warnings = append(c.Warnings, path+" 与 alias 的尾斜杠不一致，墨关按目录映射，请核对")
		}
		p.remainingBytes -= len(v.root) + len(v.index)
		if p.remainingBytes < 0 {
			return
		}
		r.Root, r.Alias, r.Index, r.Indexes, r.CacheSeconds, r.AutoIndex = strings.TrimRight(v.root, "/"), v.alias, v.index, v.indexes, v.cacheSeconds, v.autoIndex
		if r.Root == "" {
			c.reject("静态目录不能是文件系统根目录")
			return
		}
		if r.Index == "" {
			r.Index = "index.html"
		}
		if args := v.tryFiles; len(args) > 0 {
			indexURI := "/" + r.Index
			if r.Alias {
				indexURI = strings.TrimRight(path, "/") + indexURI
			}
			if (len(args) == 2 || len(args) == 3 && args[1] == "$uri/") && args[0] == "$uri" && args[len(args)-1] == indexURI && strings.HasSuffix(indexURI, ".html") {
				r.SPA = true
				c.Warnings = append(c.Warnings, path+" 的 SPA 回退仅适用于无扩展名路径，缺失资源返回 404")
			} else {
				r.TryFiles = args
			}
		}
	}
	// Nginx redirects the slashless sibling of a proxied prefix before
	// trying the general fallback. Keep older, manually defined sites opt-in.
	r.AutoSlash = (len(r.Upstreams) > 0 || r.App != nil) && !r.Exact && !r.Regex &&
		r.Path != "/" && strings.HasSuffix(r.Path, "/")
	c.Site.Routes = append(c.Site.Routes, r)
}

func (p *parser) convertRoutes(c *ImportCandidate, nodes []directive, defaults content) (redirect, redirectOnly bool) {
	if defaults.unsupported {
		c.reject("上层 http 块包含无法自动迁移的指令，请核对全局警告")
	}
	nodes = c.resolveAuth(nodes)
	base := c.readContent(nodes, defaults, serverScope, "server")
	if !reflect.ValueOf(base.web).IsZero() {
		c.Site.Web = &base.web
	}
	hasDefault, hasLocation := false, false
	for _, d := range nodes {
		if d.name != "location" {
			continue
		}
		hasLocation = true
		r, ok := locationPath(d)
		if !ok {
			c.reject("不支持动态或无效 location，请手动配置分流")
			c.Report = append(c.Report, report(d, "server", "unsupported", "无效路径"))
			continue
		}
		if len(c.Site.Routes) >= 256 || len(r.Path) > 4096 {
			c.reject("单站点最多转换 256 条路径，路径最长 4096 字节")
			break
		}
		label := "location " + strings.Join(d.args, " ")
		if len(label) > 256 {
			label = label[:256] + "…"
		}
		if r.Path == "/" && !r.Exact && !r.Regex {
			if hasDefault {
				c.reject("重复的 location /")
			}
			hasDefault = true
		}
		before, rejected := len(c.Warnings), c.rejections
		body := c.certificateLocation(r, d.body, base, label)
		local := c.readContent(body, base, locationScope, label)
		if len(body) < len(d.body) && local.root != "" {
			if c.Site.Web == nil {
				c.Site.Web = new(model.WebConfig)
			}
			c.Site.Web.BaotaCompat = true
		}
		p.addRoute(c, r, local, true)
		status, detail := "converted", ""
		if len(c.Warnings) > before {
			status = "changed"
			detail = c.Warnings[len(c.Warnings)-1]
			if c.rejections > rejected {
				status = "unsupported"
			}
		}
		c.Report = append(c.Report, report(d, label, status, detail))
	}
	if base.redirect && !c.Site.TLSEnabled {
		if hasLocation || base.target != "" || base.redirectTo != nil || base.status != 0 {
			c.reject("HTTP 跳转与其他处理规则并存，请核对优先顺序")
		}
		c.Site.Routes = []model.PathRoute{{Path: "/", Redirect: &model.Redirect{Location: sameHostHTTPS, Code: base.web.RedirectCode}}}
		base.web.RedirectCode = 0
		if reflect.ValueOf(base.web).IsZero() {
			c.Site.Web = nil
		}
		return true, true
	}
	if (base.redirectTo != nil || base.status != 0) && hasLocation {
		c.reject("server 级 return 与 location 并存，请确认实际可达路径")
	}
	if !hasDefault && (base.root != "" || base.target != "" || base.tryFiles != nil || base.app.Protocol != "" || base.redirectTo != nil || base.status != 0) {
		p.addRoute(c, model.PathRoute{Path: "/"}, base, false)
	}
	if len(c.Site.Routes) == 0 && len(c.Site.Upstreams) == 0 && c.Supported &&
		!slices.ContainsFunc(base.web.Rewrites, func(r model.Rewrite) bool { return r.Pattern != "" || r.NginxReturn }) {
		c.reject("未找到静态目录或代理目标")
	}
	return base.redirect, false
}
func parseExpires(value string) (int, bool) {
	if value == "off" {
		return 0, true
	}
	unit := 1
	if len(value) > 1 {
		if n := map[byte]int{'s': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800, 'M': 2592000, 'y': 31536000}[value[len(value)-1]]; n != 0 {
			unit = n
			value = value[:len(value)-1]
		}
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 0 || n > 31536000/unit {
		return 0, false
	}
	return n * unit, true
}
