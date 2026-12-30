package model

import (
	"encoding/json"
	"fmt"
	"mime"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// PathRoute has one target. Literal aliases strip the prefix, while a
// regular expression always keeps the entire path for the target.
type PathRoute struct {
	Status            int              `json:"status,omitempty"`
	StatusBody        string           `json:"status_body,omitempty"`
	StatusContentType string           `json:"status_content_type,omitempty"`
	Path              string           `json:"path"`
	Exact             bool             `json:"exact,omitempty"`
	Regex             bool             `json:"regex,omitempty"`
	IgnoreCase        bool             `json:"ignore_case,omitempty"`
	Priority          bool             `json:"priority,omitempty"`
	When              []RouteCondition `json:"when,omitempty"`
	Root              string           `json:"root,omitempty"`
	Alias             bool             `json:"alias,omitempty"`
	Index             string           `json:"index,omitempty"`
	Indexes           []string         `json:"indexes,omitempty"`
	AutoIndex         bool             `json:"autoindex,omitempty"`
	TryFiles          []string         `json:"try_files,omitempty"`
	SPA               bool             `json:"spa,omitempty"`
	CacheSeconds      int              `json:"cache_seconds,omitempty"`
	Upstreams         []Upstream       `json:"upstreams,omitempty"`
	StripPrefix       bool             `json:"strip_prefix,omitempty"`
	AutoSlash         bool             `json:"auto_slash,omitempty"`
	AutoSlashCode     int              `json:"auto_slash_code,omitempty"` // 0 keeps the original 301 behavior
	App               *AppGateway      `json:"app,omitempty"`
	Redirect          *Redirect        `json:"redirect,omitempty"`
	Policy            *HTTPPolicy      `json:"policy,omitempty"`
}

func normalizeUpstreams(nodes []Upstream) []Upstream {
	nodes = slices.Clone(nodes)
	for i := range nodes {
		u := &nodes[i]
		if u.Weight == 0 {
			u.Weight = 1
		}
		u.Healthy, u.LatencyMS, u.LastError, u.Unreported = true, 0, "", false
	}
	return nodes
}

func ValidDocumentRoot(root string) bool {
	return filepath.IsAbs(root) && filepath.Dir(filepath.Clean(root)) != filepath.Clean(root) &&
		!strings.ContainsAny(root, "\x00\r\n$\\") && !strings.Contains(filepath.ToSlash(root), "/.")
}

func ValidRedirect(code int) bool {
	return code == 301 || code == 302 || code == 307 || code == 308
}

// Error handlers are terminal literal responses. Never replay the client's
// request (especially writes) to a second backend, or recurse into error_page.
func ValidateErrorTargets(web *WebConfig, routes []PathRoute) error {
	named := make(map[string]bool)
	for _, r := range routes {
		if !r.Regex && strings.HasPrefix(r.Path, "@") && r.Status != 0 && len(r.When) == 0 &&
			(r.Policy == nil || r.Policy.Auth == nil && len(r.Policy.Rewrites) == 0 && len(r.Policy.ErrorPages) == 0) {
			named[r.Path] = true
		}
	}
	check := func(p *HTTPPolicy) error {
		if p == nil {
			return nil
		}
		for _, page := range p.ErrorPages {
			if page.Named != "" && !named[page.Named] {
				return fmt.Errorf("error_page %d 需要指向已定义且仅返回固定错误响应的命名路径 %q", page.Code, page.Named)
			}
		}
		return nil
	}
	if web != nil {
		if err := check(&web.HTTPPolicy); err != nil {
			return err
		}
	}
	for _, r := range routes {
		if err := check(r.Policy); err != nil {
			return err
		}
	}
	return nil
}

func ValidateRoutes(routes []PathRoute) error {
	if len(routes) > 256 {
		return fmt.Errorf("最多允许 256 条路径规则")
	}
	type key struct {
		path, when                string
		exact, regex, insensitive bool
	}
	named := make(map[string]bool)
	for _, r := range routes {
		if strings.HasPrefix(r.Path, "@") && !r.Regex {
			named[r.Path] = true
		}
	}
	seen := make(map[key]bool, len(routes))
	for i, r := range routes {
		k := key{path: r.Path, exact: r.Exact, regex: r.Regex, insensitive: r.IgnoreCase}
		if len(r.When) > 0 {
			conditions, _ := json.Marshal(r.When)
			k.when = string(conditions)
		}
		if r.Regex {
			if r.Exact || r.Priority || r.StripPrefix || r.Alias || r.Path == "" || len(r.Path) > 2048 {
				return fmt.Errorf("路径规则 %d 正则不能与精确、优先前缀、alias 或移除前缀同时使用", i+1)
			}
			if _, err := regexp.Compile(r.Path); err != nil {
				return fmt.Errorf("路径规则 %d 正则无效: %w", i+1, err)
			}
		} else if named[r.Path] {
			if r.Exact || r.IgnoreCase || r.Priority || r.StripPrefix || r.Alias || !regexp.MustCompile(`^@[A-Za-z_][A-Za-z_0-9-]{0,62}$`).MatchString(r.Path) {
				return fmt.Errorf("命名路径 %q 无效", r.Path)
			}
		} else if !strings.HasPrefix(r.Path, "/") || strings.ContainsAny(r.Path, "?#\\\x00\r\n") ||
			(r.Path != "/" && path.Clean(r.Path) != strings.TrimSuffix(r.Path, "/")) || r.Path == "//" ||
			r.Exact && r.Priority || r.IgnoreCase && (r.StripPrefix || r.Alias) {
			return fmt.Errorf("路径规则 %d 需要规范的绝对 URL 路径，忽略大小写时不能移除前缀", i+1)
		}
		if r.IgnoreCase && !r.Regex {
			k.path = strings.ToLower(r.Path)
		}
		if seen[k] {
			return fmt.Errorf("路径规则重复 %q", r.Path)
		}
		seen[k] = true
		targets := 0
		for _, present := range []bool{r.Root != "", len(r.Upstreams) > 0, r.App != nil, r.Redirect != nil, r.Status != 0} {
			if present {
				targets++
			}
		}
		if targets != 1 {
			return fmt.Errorf("路径 %q 需指定静态目录、代理上游、应用网关、状态码或跳转，不能同时指定", r.Path)
		}
		if r.Status != 0 && (r.Status < 400 || r.Status > 599) {
			return fmt.Errorf("路径 %q 仅支持返回 400 到 599 状态码", r.Path)
		}
		if r.StatusBody != "" || r.StatusContentType != "" {
			typ, params, err := mime.ParseMediaType(r.StatusContentType)
			if r.Status == 0 || len(r.StatusBody) > 128<<10 || !utf8.ValidString(r.StatusBody) ||
				err != nil || len(r.StatusContentType) > 128 || strings.ContainsAny(r.StatusContentType, "\x00\r\n") ||
				(typ != "text/plain" && typ != "text/html" && typ != "application/json") ||
				len(params) > 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "utf-8")) {
				return fmt.Errorf("路径 %q 的错误响应需要 4xx/5xx 状态码，正文限 128 KiB UTF-8 文本、HTML 或 JSON", r.Path)
			}
		}
		if r.Redirect != nil && (!ValidRedirect(r.Redirect.Code) || r.Redirect.Location == "") {
			return fmt.Errorf("路径 %q 跳转地址或状态码无效", r.Path)
		}
		if r.AutoSlashCode != 0 && (!r.AutoSlash || (r.AutoSlashCode != 301 && r.AutoSlashCode != 308)) {
			return fmt.Errorf("路径 %q 需开启自动补斜杠，跳转状态码仅支持 301 或 308", r.Path)
		}
		if r.AutoSlash && (r.Regex || r.Exact || r.IgnoreCase || r.Path == "/" || !strings.HasSuffix(r.Path, "/") ||
			r.App == nil && len(r.Upstreams) == 0) {
			return fmt.Errorf("路径 %q 仅区分大小写且以 / 结尾的非根代理或应用前缀可自动补斜杠", r.Path)
		}
		if r.StripPrefix && len(r.Upstreams) == 0 {
			return fmt.Errorf("仅代理路径可移除前缀")
		}
		if r.Root == "" {
			if r.Alias || r.SPA || r.Index != "" || r.CacheSeconds != 0 || r.AutoIndex || len(r.Indexes)+len(r.TryFiles) > 0 {
				return fmt.Errorf("路径 %q 不支持静态目录选项", r.Path)
			}
			continue
		}
		if !ValidDocumentRoot(r.Root) {
			return fmt.Errorf("路径 %q 需使用非根目录且不含隐藏路径的绝对目录", r.Path)
		}
		if r.CacheSeconds < 0 || r.CacheSeconds > 31536000 || len(r.Indexes) > 15 || len(r.TryFiles) > 16 || r.SPA && len(r.TryFiles) > 0 {
			return fmt.Errorf("路径 %q 的首页、文件查找规则或缓存时间无效", r.Path)
		}
		for _, name := range append([]string{r.Index}, r.Indexes...) {
			if strings.HasPrefix(name, ".") || strings.ContainsAny(name, "/\\\x00\r\n$") {
				return fmt.Errorf("路径 %q 的首页必须为非隐藏文件名", r.Path)
			}
		}
		for j, arg := range r.TryFiles {
			if j == len(r.TryFiles)-1 {
				if arg == "=404" || arg == "=403" || named[arg] {
					continue
				}
				arg = strings.TrimSuffix(strings.TrimSuffix(arg, "?$args"), "?$query_string")
			} else if strings.HasPrefix(arg, "$uri") {
				arg = "/file" + strings.TrimPrefix(arg, "$uri")
			}
			if !strings.HasPrefix(arg, "/") || strings.ContainsAny(arg, "$?#\\\x00\r\n") || strings.Contains(arg, "//") ||
				strings.Contains(arg, "/.") || len(arg) > 4096 {
				return fmt.Errorf("路径 %q 的 try_files 第 %d 项无效", r.Path, j+1)
			}
		}
	}
	return nil
}
