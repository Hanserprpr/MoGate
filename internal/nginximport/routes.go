package nginximport

import (
	"fmt"
	"strconv"
	"strings"

	"mogate/internal/model"
)

func (c *ImportCandidate) reject(message string) {
	c.Supported = false
	c.Warnings = append(c.Warnings, message)
}

type contentScope int

const (
	httpScope contentScope = iota
	serverScope
	locationScope
)

type content struct {
	unsupported         bool
	root, index, target string
	alias, redirect     bool
	tryFiles            []string
	cacheSeconds        int
}

func httpsRedirect(d directive) bool {
	switch d.name {
	case "return":
		return (d.arg(0) == "301" || d.arg(0) == "308") && strings.HasPrefix(d.arg(1), "https://")
	case "rewrite":
		return strings.HasPrefix(d.arg(1), "https://") && d.arg(2) == "permanent"
	}
	return false
}

// Only inherit settings that Nginx carries into a child location. In
// particular, try_files and proxy_pass are local to their own blocks.
func (c *ImportCandidate) readContent(nodes []directive, parent content, scope contentScope) content {
	v := content{root: parent.root, index: parent.index, cacheSeconds: parent.cacheSeconds}
	for _, d := range nodes {
		switch d.name {
		case "include":
			if scope != httpScope {
				c.reject("站点内的 include 未展开，请补齐引用的配置后再导入")
			}
		case "location":
			if scope == locationScope {
				c.reject("暂不支持嵌套 location，请展开为独立的路径规则")
			}
		case "root", "alias":
			if len(d.args) != 1 || d.arg(0) == "" || strings.Contains(d.arg(0), "$") {
				c.reject("静态目录需要固定的绝对路径，不支持动态 " + d.name)
			}
			v.root, v.alias = d.arg(0), d.name == "alias"
			if v.alias && scope != locationScope {
				c.reject("alias 仅支持 location 内的目录映射")
			}
		case "index":
			v.index = d.arg(0)
			if len(d.args) > 1 {
				c.Warnings = append(c.Warnings, "index 仅采用第一个首页文件 "+v.index+"，请确认文件存在")
			}
			if v.index == "" || strings.Contains(v.index, "$") {
				c.reject("index 需要固定的首页文件名")
			}
		case "try_files":
			if len(d.args) < 2 {
				c.reject("无效的 try_files 指令")
			}
			v.tryFiles = d.args
		case "expires":
			seconds, ok := parseExpires(d.arg(0))
			if !ok || len(d.args) != 1 {
				c.Warnings = append(c.Warnings, "未转换 expires 缓存设置，请手动核对")
			}
			v.cacheSeconds = seconds
		case "proxy_pass":
			if len(d.args) != 1 || d.arg(0) == "" || v.target != "" {
				c.reject("无效或重复的 proxy_pass")
			}
			v.target = d.arg(0)
		case "return", "rewrite":
			if scope == serverScope && httpsRedirect(d) {
				v.redirect = true
			} else {
				c.reject("无法自动迁移 " + d.name + " 指令，请手动核对路径")
			}
		case "if":
			if scope == serverScope && len(d.body) == 1 && httpsRedirect(d.body[0]) {
				v.redirect = true
				c.Warnings = append(c.Warnings, "请核对 if 中的 HTTPS 跳转条件，墨关按站点启用跳转")
			} else {
				c.reject("暂不支持 if 条件分流")
			}
		case "fastcgi_pass", "uwsgi_pass", "scgi_pass":
			c.reject("检测到 " + d.name + "，不支持 FastCGI 等协议，请保留 Nginx 处理此站点")
		case "deny", "allow", "internal", "auth_request", "limit_except", "secure_link", "auth_basic", "proxy_pass_request_body", "grpc_pass":
			c.reject("无法自动迁移 " + d.name + " 指令，请先核对访问控制和转发规则")
		case "sub_filter", "add_header", "autoindex", "error_page", "proxy_set_header":
			c.Warnings = append(c.Warnings, "已跳过 Nginx 专用指令 "+d.name+"，请手动确认")
		}
	}
	return v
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

func locationPath(d directive) (string, bool, bool) {
	if d.body == nil || len(d.args) < 1 || len(d.args) > 2 {
		return "", false, false
	}
	mod, path := "", d.arg(0)
	if len(d.args) == 2 {
		mod, path = path, d.arg(1)
	} else if strings.HasPrefix(path, "=") {
		mod, path = "=", path[1:]
	} else if strings.HasPrefix(path, "^~") {
		mod, path = "^~", path[2:]
	}
	return path, mod == "=", (mod == "" || mod == "=" || mod == "^~") && strings.HasPrefix(path, "/") && !strings.Contains(path, "$")
}

func (p *parser) addRoute(c *ImportCandidate, path string, exact bool, v content) {
	r := model.PathRoute{Path: path, Exact: exact}
	if v.target != "" {
		if v.alias || v.tryFiles != nil {
			c.reject(path + " 同时包含 proxy_pass 和 alias 或 try_files，无法自动分流")
			return
		}
		p.resolveTarget(c, &r, v.target)
		if len(r.Upstreams) == 0 {
			return
		}
		if path == "/" && !exact && !r.StripPrefix {
			c.Site.Upstreams = r.Upstreams
			return
		}
	} else {
		if v.root == "" {
			c.reject(path + " 缺少静态目录或 proxy_pass，请指定 root 或 alias")
			return
		}
		if v.alias && exact && !strings.HasSuffix(v.root, "/") {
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
		r.Root, r.Alias, r.Index, r.CacheSeconds = strings.TrimRight(v.root, "/"), v.alias, v.index, v.cacheSeconds
		if r.Root == "" {
			c.reject("静态目录不能是文件系统根目录")
			return
		}
		if r.Index == "" {
			r.Index = "index.html"
		}
		if args := v.tryFiles; args != nil {
			indexURI := "/" + r.Index
			if r.Alias {
				indexURI = strings.TrimRight(path, "/") + indexURI
			}
			if (len(args) != 2 && len(args) != 3) || args[0] != "$uri" || len(args) == 3 && args[1] != "$uri/" ||
				(args[len(args)-1] != "=404" && args[len(args)-1] != indexURI) {
				c.reject(path + " 的 try_files 仅支持 $uri [ $uri/ ] 后接首页路径或 =404")
				return
			}
			r.SPA = args[len(args)-1] == indexURI
		}
	}
	c.Site.Routes = append(c.Site.Routes, r)
}

// Resolve explicit locations first. A server-level root remains the default
// only in the absence of a prefix location / (an exact = / is distinct).
func (p *parser) convertRoutes(c *ImportCandidate, nodes []directive, defaults content) (redirect, redirectOnly bool) {
	if defaults.unsupported {
		c.reject("上层 http 块包含无法自动迁移的指令，请核对全局警告")
	}
	base := c.readContent(nodes, defaults, serverScope)
	hasDefault, hasLocation := false, false
	for _, d := range nodes {
		if d.name != "location" {
			continue
		}
		hasLocation = true
		path, exact, ok := locationPath(d)
		if !ok {
			c.reject(fmt.Sprintf("不支持正则、命名或动态 location %s，请手动配置分流", strings.Join(d.args, " ")))
			continue
		}
		if path == "/" && !exact {
			if hasDefault {
				c.reject("重复的 location /")
			}
			hasDefault = true
		}
		p.addRoute(c, path, exact, c.readContent(d.body, base, locationScope))
	}
	if base.redirect && !hasLocation && base.target == "" {
		c.Supported = false
		return true, true
	}
	if !hasDefault && (base.root != "" || base.target != "" || base.tryFiles != nil) {
		p.addRoute(c, "/", false, base)
	}
	if len(c.Site.Routes) == 0 && len(c.Site.Upstreams) == 0 && c.Supported {
		c.reject("未找到静态目录或 proxy_pass 上游")
	}
	return base.redirect, false
}
