package model

import (
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// PathRoute maps a literal location to either a document directory or a pool.
// Root preserves the request path. Alias removes the matching prefix first.
type PathRoute struct {
	Path         string     `json:"path"`
	Exact        bool       `json:"exact,omitempty"`
	Root         string     `json:"root,omitempty"`
	Alias        bool       `json:"alias,omitempty"`
	Index        string     `json:"index,omitempty"`
	SPA          bool       `json:"spa,omitempty"`
	CacheSeconds int        `json:"cache_seconds,omitempty"`
	Upstreams    []Upstream `json:"upstreams,omitempty"`
	StripPrefix  bool       `json:"strip_prefix,omitempty"`
}

func normalizeUpstreams(nodes []Upstream) []Upstream {
	nodes = slices.Clone(nodes)
	for i := range nodes {
		u := &nodes[i]
		if u.Weight == 0 {
			u.Weight = 1
		}
		u.Healthy, u.LatencyMS, u.LastError = true, 0, ""
	}
	return nodes
}

func ValidateRoutes(routes []PathRoute) error {
	if len(routes) > 256 {
		return fmt.Errorf("最多允许 256 条路径规则")
	}
	type key struct {
		path  string
		exact bool
	}
	seen := make(map[key]bool, len(routes))
	for i, r := range routes {
		k := key{r.Path, r.Exact}
		if !strings.HasPrefix(r.Path, "/") || strings.ContainsAny(r.Path, "?#\\\x00\r\n") ||
			(r.Path != "/" && path.Clean(r.Path) != strings.TrimSuffix(r.Path, "/")) || r.Path == "//" {
			return fmt.Errorf("路径规则 %d 需要规范的绝对 URL 路径", i+1)
		}
		if seen[k] {
			return fmt.Errorf("路径规则重复 %q", r.Path)
		}
		seen[k] = true
		if (r.Root == "") == (len(r.Upstreams) == 0) {
			return fmt.Errorf("路径 %q 需指定静态目录或代理上游，不能同时指定", r.Path)
		}
		if r.Root == "" {
			if r.Alias || r.SPA || r.Index != "" || r.CacheSeconds != 0 {
				return fmt.Errorf("代理路径 %q 不支持静态目录选项", r.Path)
			}
			continue
		}
		if !filepath.IsAbs(r.Root) || filepath.Dir(filepath.Clean(r.Root)) == filepath.Clean(r.Root) ||
			strings.ContainsAny(r.Root, "\x00\r\n$\\") || strings.Contains(filepath.ToSlash(r.Root), "/.") {
			return fmt.Errorf("路径 %q 需使用非根目录且不含隐藏路径的绝对目录", r.Path)
		}
		if strings.HasPrefix(r.Index, ".") || strings.ContainsAny(r.Index, "/\\\x00\r\n$") ||
			r.StripPrefix || r.CacheSeconds < 0 || r.CacheSeconds > 31536000 {
			return fmt.Errorf("路径 %q 的首页、前缀或缓存时间无效", r.Path)
		}
	}
	return nil
}
