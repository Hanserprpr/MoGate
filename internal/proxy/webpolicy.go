package proxy

import (
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/net/http/httpguts"
	"mogate/internal/model"
)

type compiledPolicy struct {
	model.HTTPPolicy
	rewrites  []rewriteRule
	transport http.RoundTripper
	cache     *responseCache
}

type rewriteRule struct {
	model.Rewrite
	re           *regexp.Regexp
	conditions   []condition
	returnOrigin string
}

func validField(name string, request bool) bool {
	if !httpguts.ValidHeaderFieldName(name) || len(name) > 128 {
		return false
	}
	lower := strings.ToLower(name)
	switch lower {
	case "connection", "proxy-connection", "transfer-encoding", "te", "trailer", "upgrade", "keep-alive", "content-length",
		"content-encoding", "content-range", "via", "forwarded", "x-real-ip", "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host",
		"proxy-authorization", "proxy-authenticate":
		return false
	case "host":
		return request
	case "range", "if-range", "accept-encoding", "expect":
		return !request
	}
	return !strings.HasPrefix(lower, "x-mogate-") && !strings.HasPrefix(lower, "sec-websocket-")
}

func checkHeaders(rules []model.HeaderRule, request bool, names map[string]bool) error {
	if len(rules) > 64 {
		return fmt.Errorf("最多 64 条请求头或响应头规则")
	}
	for _, h := range rules {
		if request && strings.EqualFold(h.Name, "X-Forwarded-Proto") && h.Value == "https" && (h.Op == "" || h.Op == "set") {
			continue
		}
		if !validField(h.Name, request) || (strings.EqualFold(h.Name, "Host") && (h.Op == "remove" || h.Op == "add" || h.Value == "")) {
			return fmt.Errorf("不能改写受保护或无效的标头 %q", h.Name)
		}
		switch h.Op {
		case "remove":
			if h.Value != "" {
				return fmt.Errorf("移除标头 %q 时不能指定值", h.Name)
			}
		case "", "set", "add":
		default:
			return fmt.Errorf("标头 %q 操作无效", h.Name)
		}
		if !h.SafeValue() {
			return fmt.Errorf("敏感标头 %q 仅允许移除或引用单个 $http_ 变量，不可填写固定凭据", h.Name)
		}
		if !httpguts.ValidHeaderFieldValue(h.Value) {
			return fmt.Errorf("标头 %q 的值无效", h.Name)
		}
		if err := checkTemplate(h.Value, names, 0); err != nil {
			return err
		}
	}
	return nil
}

func validateProxy(o model.ProxyOptions) error {
	for _, n := range []int{o.ConnectTimeoutSec, o.ReadTimeoutSec, o.SendTimeoutSec, o.ClientTimeoutSec} {
		if n < 0 || n > 86400 {
			return fmt.Errorf("超时范围为 0 到 86400 秒")
		}
	}
	for _, mode := range []string{o.Buffering, o.RequestBuffering} {
		if mode != "" && mode != "on" && mode != "off" {
			return fmt.Errorf("缓冲设置应为 on 或 off")
		}
	}
	if o.RetryCount() < 0 || o.RetryCount() > 5 || o.MaxBodyBytes < 0 || o.MaxBodyBytes > 1<<40 ||
		o.BufferKB < 0 || o.BufferKB > 16384 || o.LimitRateKB < 0 || o.LimitRateKB > 1<<24 || o.LimitAfterKB < 0 || o.LimitAfterKB > 1<<30 {
		return fmt.Errorf("代理重试、体积、缓冲或带宽参数超出范围")
	}
	return nil
}

func absoluteHTTP(s string) (*url.URL, bool) {
	u, err := url.Parse(s)
	return u, err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil &&
		!strings.ContainsAny(s, "\\\r\n\x00")
}

func checkCORS(c *model.CORSConfig) error {
	if len(c.Origins) == 0 || len(c.Origins) > 128 || c.MaxAge < 0 || c.MaxAge > 86400 {
		return fmt.Errorf("CORS 需要允许的来源，预检有效期为 0 到 86400 秒")
	}
	for _, s := range c.Origins {
		if s == "*" && !c.Credentials {
			continue
		}
		if u, ok := absoluteHTTP(s); !ok || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(s, "*?#") {
			return fmt.Errorf("无效的 CORS 来源 %q，携带凭据时请逐项指定来源", s)
		}
	}
	for _, fields := range [][]string{c.Methods, c.Headers, c.Expose} {
		for _, name := range fields {
			if !httpguts.ValidHeaderFieldName(name) {
				return fmt.Errorf("CORS 名称无效 %q", name)
			}
		}
	}
	return nil
}

func checkLocation(dest string, names map[string]bool, groups int, external bool) error {
	if err := checkTemplate(dest, names, groups); err != nil {
		return err
	}
	if strings.HasPrefix(dest, "/") && !strings.HasPrefix(dest, "//") && !strings.Contains(dest, "\\") {
		return nil
	}
	if external {
		test := strings.NewReplacer("$request_uri", "/request", "${request_uri}", "/request", "$uri", "/uri", "${uri}", "/uri").Replace(dest)
		if u, ok := absoluteHTTP(test); ok && (!strings.Contains(u.Host, "$") || u.Host == "$host" || u.Host == "$http_host" || u.Host == "${host}" || u.Host == "${http_host}") {
			return nil
		}
	}
	return fmt.Errorf("重写目标必须是本地绝对路径，跳转也可使用固定 HTTP(S) 地址")
}

func compilePolicy(p model.HTTPPolicy, names, mapNames map[string]bool) (*compiledPolicy, error) {
	c := &compiledPolicy{HTTPPolicy: p}
	if err := c.compileRewrites(names, mapNames); err != nil {
		return nil, err
	}
	if err := validateProxy(p.Proxy); err != nil {
		return nil, err
	}
	if err := checkHeaders(p.RequestHeaders, true, names); err != nil {
		return nil, err
	}
	if err := checkHeaders(p.ResponseHeaders, false, names); err != nil {
		return nil, err
	}
	if p.CORS != nil {
		if err := checkCORS(p.CORS); err != nil {
			return nil, err
		}
	}
	if a := p.Auth; a != nil {
		u, ok := absoluteHTTP(a.URL)
		if !ok || strings.Contains(a.URL, "$") || u.Fragment != "" || a.TimeoutSec < 0 || a.TimeoutSec > 60 {
			return nil, fmt.Errorf("外部认证需要固定 HTTP(S) 地址及 0 到 60 秒超时")
		}
		for _, k := range a.CopyHeaders {
			if !validField(k, true) || strings.EqualFold(k, "Host") || strings.EqualFold(k, "Cookie") {
				return nil, fmt.Errorf("不可从外部认证复制标头 %q", k)
			}
		}
	}
	if cp := p.Compression; cp != nil {
		if cp.Level < 0 || cp.Level > 9 || cp.MinBytes < 0 || cp.MinBytes > 1<<24 {
			return nil, fmt.Errorf("压缩等级或最小体积无效")
		}
		for _, typ := range cp.Types {
			if _, _, err := mime.ParseMediaType(typ); err != nil || !strings.Contains(typ, "/") {
				return nil, fmt.Errorf("压缩类型 %q 无效", typ)
			}
		}
	}
	if cache := p.Cache; cache != nil {
		if cache.SmartTTL != 0 && cache.TTL != 0 {
			return nil, fmt.Errorf("智能缓存与固定缓存有效期不能同时设置")
		}
		if cache.TTL < 0 || cache.TTL > 31536000 || cache.SmartTTL < 0 || cache.SmartTTL > 31536000 ||
			cache.Stale < 0 || cache.Stale > 604800 ||
			cache.MaxMB < 0 || cache.MaxMB > 512 || cache.ObjectKB < 0 || cache.ObjectKB > 16384 {
			return nil, fmt.Errorf("代理缓存参数超出范围")
		}
		if err := checkTemplate(cache.Key, names, 0); err != nil {
			return nil, err
		}
		if cache.TTL > 0 || cache.SmartTTL > 0 {
			c.cache = newResponseCache(*cache)
		}
	}
	if len(p.ErrorPages) > 32 {
		return nil, fmt.Errorf("最多允许 32 个错误页")
	}
	if p.InterceptErrors != "" && p.InterceptErrors != "on" && p.InterceptErrors != "off" {
		return nil, fmt.Errorf("intercept_errors 仅支持 on 或 off")
	}
	for _, page := range p.ErrorPages {
		if page.Named != "" {
			if page.Code < 400 || page.Code > 599 || page.Status != 0 && (page.Status < 400 || page.Status > 599) ||
				page.HTML != "" || page.Root != "" || page.File != "" {
				return nil, fmt.Errorf("命名错误页仅支持 4xx/5xx 状态码，不可同时指定 HTML 或文件")
			}
			continue
		}
		if page.Code < 400 || page.Code > 599 || page.Status != 0 || len(page.HTML) > 128<<10 ||
			(page.HTML == "") == (page.File == "") || page.File != "" && (!model.ValidDocumentRoot(page.Root) || !strings.HasPrefix(page.File, "/") ||
			!validRoutePath(page.File) || strings.Contains(page.File, "/.") || !isErrorDocument(page.File)) {
			return nil, fmt.Errorf("错误页需使用 400 到 599 状态码及 HTML 内容或站点内 HTML 文件")
		}
	}
	return c, nil
}

func isErrorDocument(name string) bool {
	s := strings.ToLower(name)
	return strings.HasSuffix(s, ".html") || strings.HasSuffix(s, ".htm")
}

// Scalar zero values inherit site defaults. A nested record replaces its
// parent as a unit. Header operations run in site then location order.
func inheritPolicy(base model.HTTPPolicy, local *model.HTTPPolicy) model.HTTPPolicy {
	base.Rewrites = nil
	if local == nil {
		return base
	}
	base.RequestHeaders = slices.Concat(base.RequestHeaders, local.RequestHeaders)
	base.ResponseHeaders = slices.Concat(base.ResponseHeaders, local.ResponseHeaders)
	if local.ReplaceErrorPages {
		base.ErrorPages = local.ErrorPages
	} else {
		base.ErrorPages = slices.Concat(local.ErrorPages, base.ErrorPages)
	}
	if local.InterceptErrors != "" {
		base.InterceptErrors = local.InterceptErrors
	}
	base.Rewrites = local.Rewrites
	if local.CORS != nil {
		base.CORS = local.CORS
	}
	if local.Auth != nil {
		base.Auth = local.Auth
	}
	if local.Compression != nil {
		base.Compression = local.Compression
	}
	if local.Cache != nil {
		base.Cache = local.Cache
	}
	dst, src := &base.Proxy, local.Proxy
	if src.ConnectTimeoutSec != 0 {
		dst.ConnectTimeoutSec = src.ConnectTimeoutSec
	}
	if src.ReadTimeoutSec != 0 {
		dst.ReadTimeoutSec = src.ReadTimeoutSec
	}
	if src.SendTimeoutSec != 0 {
		dst.SendTimeoutSec = src.SendTimeoutSec
	}
	if src.ClientTimeoutSec != 0 {
		dst.ClientTimeoutSec = src.ClientTimeoutSec
	}
	if src.Retries != nil {
		dst.Retries = src.Retries
	}
	if src.MaxBodyBytes != 0 {
		dst.MaxBodyBytes = src.MaxBodyBytes
	}
	if src.RequestBuffering != "" {
		dst.RequestBuffering = src.RequestBuffering
	}
	if src.Buffering != "" {
		dst.Buffering = src.Buffering
	}
	if src.BufferKB != 0 {
		dst.BufferKB = src.BufferKB
	}
	if src.LimitRateKB != 0 {
		dst.LimitRateKB = src.LimitRateKB
	}
	if src.LimitAfterKB != 0 {
		dst.LimitAfterKB = src.LimitAfterKB
	}
	return base
}
