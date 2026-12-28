package nginximport

import (
	"net/url"
	"slices"
	"strconv"
	"strings"

	"mogate/internal/model"
)

func sizeValue(raw string) (int64, bool) {
	multiple := int64(1)
	if len(raw) > 0 {
		switch raw[len(raw)-1] {
		case 'k', 'K':
			multiple = 1 << 10
		case 'm', 'M':
			multiple = 1 << 20
		case 'g', 'G':
			multiple = 1 << 30
		}
		if multiple > 1 {
			raw = raw[:len(raw)-1]
		}
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	return n * multiple, err == nil && n >= 0 && n <= (1<<40)/multiple
}

func importLogFormat(d directive) (string, bool) {
	if len(d.args) < 2 || d.arg(0) == "" {
		return "", false
	}
	parts := d.args[1:]
	if parts[0] == "escape=default" {
		parts = parts[1:]
	} else if strings.HasPrefix(parts[0], "escape=") {
		return "", false
	}
	cfg := model.AccessLogConfig{Format: strings.Join(parts, "")}
	return cfg.Format, cfg.Format != "" && cfg.Validate() == nil
}

func (v *content) options(d directive, scope contentScope) (string, string) {
	key, arg := d.name, d.arg(0)
	cfg := &v.web
	opt := &cfg.Proxy
	invalid := func() (string, string) { return "unsupported", key + " 参数不能安全转换，请手动配置" }
	if strings.HasPrefix(key, "gzip") || strings.HasPrefix(key, "brotli") {
		if cfg.Compression == nil {
			cfg.Compression = new(model.Compression)
			if v.inheritedCompression != nil {
				*cfg.Compression = *v.inheritedCompression
			}
		}
	}
	switch key {
	case "proxy_cache", "proxy_cache_valid", "proxy_cache_key", "proxy_cache_use_stale":
		v.cacheChanged = true
	}
	switch key {
	case "proxy_set_header", "add_header", "proxy_hide_header":
		if arg == "" || key == "proxy_set_header" && len(d.args) != 2 {
			return invalid()
		}
		h := model.HeaderRule{Name: arg, Value: d.arg(1)}
		if !h.SafeValue() {
			return "unsupported", "敏感标头不从配置文件复制固定值"
		}
		if key == "proxy_hide_header" {
			h.Op = "remove"
			cfg.ResponseHeaders = append(cfg.ResponseHeaders, h)
			break
		}
		if len(d.args) < 2 {
			return invalid()
		}
		if key == "add_header" && strings.EqualFold(arg, "Alt-Svc") && strings.HasPrefix(h.Value, "h3=") {
			return "changed", "由 HTTP/3 监听自动生成 Alt-Svc，请核对有效期"
		}
		if key == "add_header" {
			h.Op = "add"
			cfg.ResponseHeaders = append(cfg.ResponseHeaders, h)
			if d.arg(2) != "always" {
				return "changed", "add_header 将应用于全部内容响应状态码"
			}
			break
		}
		switch strings.ToLower(arg) {
		case "forwarded":
			// ReverseProxy.Rewrite removes incoming Forwarded before building
			// the outbound request. Never allow a custom value to replace it.
			if h.Value != "" {
				return "unsupported", "不能改写由墨关管理的 Forwarded 标头"
			}
			return "converted", "回源前自动移除 Forwarded 标头"
		case "x-forwarded-proto":
			if h.Value == "https" {
				break
			}
			return "changed", "墨关自动维护请求协议"
		case "x-forwarded-for", "x-forwarded-host", "x-real-ip", "connection", "upgrade":
			return "changed", "墨关自动维护真实 IP、转发链和协议升级标头，不直接采用自定义值"
		}
		if h.Value == "" {
			h.Op = "remove"
		}
		cfg.RequestHeaders = append(cfg.RequestHeaders, h)
	case "proxy_connect_timeout", "proxy_read_timeout", "proxy_send_timeout", "client_body_timeout", "fastcgi_connect_timeout", "fastcgi_read_timeout", "fastcgi_send_timeout", "grpc_read_timeout", "grpc_send_timeout", "grpc_connect_timeout":
		n, ok := parseExpires(arg)
		if !ok || n <= 0 || n > 86400 {
			return invalid()
		}
		switch {
		case strings.HasSuffix(key, "_connect_timeout"):
			opt.ConnectTimeoutSec = n
		case strings.HasSuffix(key, "_read_timeout"):
			opt.ReadTimeoutSec = n
		case strings.HasSuffix(key, "_send_timeout"):
			opt.SendTimeoutSec = n
		default:
			opt.ClientTimeoutSec = n
		}
	case "client_max_body_size", "limit_rate", "limit_rate_after", "proxy_buffer_size", "fastcgi_buffer_size", "gzip_min_length", "brotli_min_length":
		n, ok := sizeValue(arg)
		if !ok {
			return invalid()
		}
		kb := int((n + 1023) / 1024)
		switch key {
		case "client_max_body_size":
			opt.MaxBodyBytes = n
		case "limit_rate":
			opt.LimitRateKB = kb
		case "limit_rate_after":
			opt.LimitAfterKB = kb
		case "gzip_min_length", "brotli_min_length":
			cfg.Compression.MinBytes = int(n)
		default:
			opt.BufferKB = kb
		}
	case "proxy_buffering", "proxy_request_buffering", "fastcgi_buffering", "fastcgi_request_buffering":
		if arg != "on" && arg != "off" {
			return invalid()
		}
		if strings.HasSuffix(key, "request_buffering") {
			opt.RequestBuffering = arg
		} else {
			opt.Buffering = arg
		}
	case "proxy_buffers", "fastcgi_buffers":
		n, err := strconv.Atoi(arg)
		size, ok := sizeValue(d.arg(1))
		if !ok || err != nil || n < 1 || n > 1024 || size > 16<<20 {
			return invalid()
		}
		opt.BufferKB = int((int64(n)*size + 1023) / 1024)
		if opt.Buffering == "" {
			opt.Buffering = "on"
		}
		return "changed", "缓冲区转换为有上限的内存预读，流式响应直接转发"
	case "proxy_next_upstream_tries":
		n, err := strconv.Atoi(arg)
		if err != nil || n < 1 || n > 6 {
			return invalid()
		}
		v.triesSet = true
		if !v.retryOff {
			opt.Retries = new(n - 1)
		} else {
			opt.Retries = new(0)
		}
		return "changed", "仅无正文的 GET、HEAD 和 OPTIONS 可重试"
	case "proxy_next_upstream":
		if arg == "off" {
			v.retryOff = true
			opt.Retries = new(0)
			break
		}
		v.retryOff = false
		if !v.triesSet {
			opt.Retries = new(1)
		}
		return "changed", "重试限网络错误或 502、503、504，不重放写请求"
	case "http2":
		cfg.HTTP2 = arg == "on"
	case "proxy_http_version":
		return "changed", "HTTP 版本与 WebSocket 升级由转发器自动协商"
	case "proxy_ssl_server_name", "proxy_ssl_verify":
		return "changed", "墨关默认启用上游证书校验和 SNI，不能关闭证书校验"
	case "proxy_ssl_name":
		if scope == locationScope || strings.Contains(arg, "$") {
			return invalid()
		}
		cfg.OriginTLS.ServerName = arg
	case "gzip", "brotli":
		if arg != "on" && arg != "off" {
			return invalid()
		}
		if key == "gzip" {
			cfg.Compression.Gzip = arg == "on"
		} else {
			cfg.Compression.Brotli = arg == "on"
		}
	case "gzip_comp_level", "brotli_comp_level":
		n, err := strconv.Atoi(arg)
		if err != nil || n < 1 || n > 9 {
			return invalid()
		}
		cfg.Compression.Level = n
	case "gzip_types", "brotli_types":
		cfg.Compression.Types = append([]string{"text/html"}, d.args...)
	case "gzip_static", "brotli_static", "gzip_vary":
		return "changed", "静态资源自动协商可用的预压缩版本"
	case "proxy_cache":
		if len(d.args) != 1 || arg == "" || strings.Contains(arg, "$") {
			return invalid()
		}
		v.cacheEnabled = arg != "off"
		if v.cacheEnabled {
			return "changed", "缓存使用节点内存并按站点隔离，需要 proxy_cache_valid 指定有效期"
		}
	case "proxy_cache_valid":
		if len(d.args) != 1 && !(len(d.args) == 2 && arg == "200") {
			return invalid()
		}
		n, ok := parseExpires(d.args[len(d.args)-1])
		if !ok || n < 1 {
			return invalid()
		}
		v.cacheDefaults.TTL = n
	case "proxy_cache_key":
		v.cacheDefaults.Key = arg
		return "changed", "自定义键会附加在域名、路径和响应表示等隔离字段之后"
	case "proxy_cache_use_stale":
		if arg == "off" {
			v.cacheDefaults.Stale = 0
			break
		}
		v.cacheDefaults.Stale = 60
		return "changed", "上游失败时最多使用过期缓存 60 秒"
	case "auth_request_url":
		// Internal marker produced by resolveAuth only.
		if !d.generated {
			return invalid()
		}
		cfg.Auth = &model.ExternalAuth{URL: arg}
	case "log_format":
		if _, ok := importLogFormat(d); !ok || scope != httpScope {
			return "changed", "该日志模板包含未支持的变量或转义方式，如有引用将仅保留结构化日志"
		}
	case "access_log":
		if scope == locationScope && (arg == "off" || arg == "/dev/null") && len(d.args) == 1 {
			cfg.AccessLogOff = true
			break
		}
		if scope == locationScope {
			return "skipped", "访问日志按站点记录，未迁移 location 的日志文件"
		}
		if arg == "off" {
			cfg.AccessLog = nil
			break
		}
		cfg.AccessLog = &model.AccessLogConfig{Stdout: arg == "/dev/stdout"}
		if name := d.arg(1); name != "" && name != "combined" {
			format, ok := v.formats[name]
			if !ok {
				return "skipped", "未能转换自定义日志模板，仅保留结构化日志，请核对格式"
			}
			cfg.AccessLog.Format = format
			cfg.AccessLog.LimitClientFields = true
		}
		if len(d.args) > 2 {
			return "skipped", "日志过滤与缓冲参数需人工核对，日志默认按站点记录"
		}
		return "changed", "访问日志写入节点数据目录，支持的自定义格式保留在 line 字段中"
	case "map":
		if scope != httpScope || len(d.args) != 2 {
			return invalid()
		}
		m := model.VariableMap{Name: strings.TrimPrefix(d.arg(1), "$"), Source: arg}
		for _, row := range d.body {
			if len(row.args) != 1 || row.body != nil {
				return invalid()
			}
			if row.name == "default" {
				m.Default = row.arg(0)
				continue
			}
			item := model.MapCase{Match: row.name, Value: row.arg(0), IgnoreCase: true}
			if strings.HasPrefix(item.Match, "~") {
				item.Regex = true
				item.IgnoreCase = strings.HasPrefix(item.Match, "~*")
				item.Match = strings.TrimPrefix(strings.TrimPrefix(item.Match, "~"), "*")
			}
			m.Cases = append(m.Cases, item)
		}
		cfg.Maps = append(cfg.Maps, m)
		return "changed", "map 按配置顺序匹配，正则使用 RE2"
	case "ssl_session_tickets", "ssl_early_data", "quic_retry", "quic_gso":
		if len(d.args) != 1 || (arg != "on" && arg != "off") {
			return invalid()
		}
		return "changed", key + " 使用墨关的传输层默认设置"
	case "types_hash_max_size", "types_hash_bucket_size", "proxy_cache_path", "types", "sendfile", "tcp_nopush", "tcp_nodelay", "keepalive_timeout", "server_tokens", "error_log", "resolver", "ssl_protocols", "ssl_ciphers", "ssl_session_cache", "ssl_session_timeout", "ssl_prefer_server_ciphers":
		return "changed", key + " 采用墨关默认行为，请核对原设置"
	default:
		return "skipped", "未自动转换 " + key + "，需要人工核对"
	}
	return "converted", ""
}

func (v *content) rewrite(d directive, conditions []model.RouteCondition) (string, string) {
	if len(d.args) < 2 || len(d.args) > 3 {
		return "unsupported", "rewrite 参数无效"
	}
	rule := model.Rewrite{Pattern: d.arg(0), Replacement: d.arg(1), When: conditions}
	switch d.arg(2) {
	case "permanent":
		rule.Code = 301
	case "redirect":
		rule.Code = 302
	case "break":
	case "last":
		rule.Rematch = true
	case "":
		if strings.HasPrefix(rule.Replacement, "http://") || strings.HasPrefix(rule.Replacement, "https://") {
			rule.Code = 302
		}
	default:
		return "unsupported", "不支持的 rewrite 标志"
	}
	if strings.HasSuffix(rule.Replacement, "?") {
		rule.DropQuery = true
		rule.Replacement = strings.TrimSuffix(rule.Replacement, "?")
	}
	v.web.Rewrites = append(v.web.Rewrites, rule)
	return "changed", "rewrite 使用 RE2，每轮取第一条命中规则"
}

func (v *content) appParam(d directive) (string, string) {
	k, value := d.arg(0), d.arg(1)
	if k == "SCRIPT_FILENAME" {
		if value == "$document_root$fastcgi_script_name" || value == "$realpath_root$fastcgi_script_name" {
			return "converted", "脚本由站点目录和请求路径确定"
		}
		if file, ok := strings.CutPrefix(value, "$document_root/"); ok && !strings.Contains(file, "$") {
			v.app.Script = file
			return "converted", "固定 PHP 入口"
		}
		return "unsupported", "非标准 SCRIPT_FILENAME，请在应用网关中配置固定脚本"
	}
	switch k {
	case "QUERY_STRING", "REQUEST_METHOD", "CONTENT_TYPE", "CONTENT_LENGTH", "SCRIPT_NAME", "REQUEST_URI", "DOCUMENT_URI", "DOCUMENT_ROOT", "SERVER_PROTOCOL", "REQUEST_SCHEME", "HTTPS", "GATEWAY_INTERFACE", "SERVER_SOFTWARE", "REMOTE_ADDR", "REMOTE_PORT", "SERVER_ADDR", "SERVER_PORT", "SERVER_NAME", "REDIRECT_STATUS", "SCGI":
		return "changed", "应用网关自动设置标准参数 " + k
	}
	if len(d.args) != 2 || strings.Contains(k, "PHP_") {
		return "unsupported", "应用参数不可自动转换"
	}
	v.app.Params = append(v.app.Params, model.AppParam{Name: k, Value: value})
	return "converted", ""
}

// Only a dedicated internal exact location with a static verification URL
// may become an auth subrequest. Never publish it as an ordinary route.
func (c *ImportCandidate) resolveAuth(nodes []directive) []directive {
	targets := map[string]string{}
	for _, d := range nodes {
		if d.name != "location" || d.arg(0) != "=" {
			continue
		}
		internal, valid, target := false, true, ""
		for _, option := range d.body {
			switch option.name {
			case "internal":
				internal = true
			case "proxy_pass":
				target = option.arg(0)
			case "proxy_pass_request_body":
				valid = valid && option.arg(0) == "off"
			case "proxy_set_header":
				valid = valid && (strings.EqualFold(option.arg(0), "Content-Length") && option.arg(1) == "" ||
					strings.EqualFold(option.arg(0), "X-Original-URI") && option.arg(1) == "$request_uri")
			default:
				valid = false
			}
		}
		u, err := url.Parse(target)
		if internal && valid && err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.Path != "" && u.User == nil && !strings.Contains(target, "$") {
			targets[d.arg(1)] = target
		}
	}
	if len(targets) == 0 {
		return nodes
	}
	used := map[string]bool{}
	convert := func(d directive) directive {
		if d.name == "auth_request" && targets[d.arg(0)] != "" {
			used[d.arg(0)] = true
			d.generated = true
			d.name = "auth_request_url"
			d.args = []string{targets[d.arg(0)]}
		}
		return d
	}
	out := slices.Clone(nodes)
	for i, d := range out {
		if d.name == "location" {
			d.body = slices.Clone(d.body)
			for j, option := range d.body {
				d.body[j] = convert(option)
			}
		}
		out[i] = convert(d)
	}
	return slices.DeleteFunc(out, func(d directive) bool {
		if d.name == "location" && d.arg(0) == "=" && used[d.arg(1)] {
			c.Site.Routes = append(c.Site.Routes, model.PathRoute{Path: d.arg(1), Exact: true, Status: 404})
			c.Report = append(c.Report, report(d, "server", "changed", "转换为内部认证子请求，保留原内部路径的 404 响应"))
			return true
		}
		return false
	})
}
