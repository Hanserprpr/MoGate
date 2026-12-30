package model

import (
	"fmt"
	"path"
	"slices"
	"strings"
)

const maxTrapPaths = 100

// TrapConfig lists addresses that no visitor of this site should ever open.
// An entry with a trailing slash also covers everything below it.
type TrapConfig struct {
	Mode  string   `json:"mode"`  // off, observe or block
	Paths []string `json:"paths"` // An omitted list means the built-in defaults.
}

// Keep generic names out of the defaults. Paths such as /admin, /login and
// /config.php are real pages in Discourse, Moodle and many custom sites.
// web/src/lib/site.ts carries the same list for new sites.
var defaultTrapPaths = []string{
	"/.aws/", "/.env", "/.git/", "/.ssh/", "/.svn/",
	"/wp-login.php", "/wp-config.php", "/wp-admin/", "/wp-content/", "/wp-includes/", "/xmlrpc.php",
	"/phpmyadmin/", "/pma/", "/myadmin/", "/adminer.php",
	"/boaform/", "/cgi-bin/", "/hnap1", "/manager/html", "/solr/", "/vendor/phpunit/", "/_ignition/",
}

func DefaultTraps() TrapConfig {
	return TrapConfig{Mode: "off", Paths: slices.Clone(defaultTrapPaths)}
}

func (c TrapConfig) Active() bool { return c.Mode == "observe" || c.Mode == "block" }

// TrapPath folds case, duplicate slashes and dot segments like a request path.
func TrapPath(p string) string {
	p = strings.ToLower(p)
	clean := path.Clean(p)
	if strings.HasSuffix(p, "/") && clean != "/" {
		clean += "/"
	}
	return clean
}

func (c TrapConfig) Normalized() TrapConfig {
	if c.Mode == "" {
		c.Mode = "off"
	}
	if c.Paths == nil {
		c.Paths = slices.Clone(defaultTrapPaths)
		return c
	}
	out := make([]string, 0, len(c.Paths))
	for _, p := range c.Paths {
		if p = TrapPath(strings.TrimSpace(p)); !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	c.Paths = out
	return c
}

func (c TrapConfig) Validate() error {
	if c.Mode != "" && c.Mode != "off" && !c.Active() {
		return fmt.Errorf("陷阱路径模式应为 off、observe 或 block")
	}
	if c.Active() && len(c.Paths) == 0 {
		return fmt.Errorf("请至少填写一条陷阱路径")
	}
	if len(c.Paths) > maxTrapPaths {
		return fmt.Errorf("陷阱路径最多 %d 条", maxTrapPaths)
	}
	for _, raw := range c.Paths {
		p := strings.TrimSpace(raw)
		if !strings.HasPrefix(p, "/") || len(p) > 200 || strings.ContainsAny(p, "?#*%\\ \t\r\n") {
			return fmt.Errorf("陷阱路径「%.60s」无效，请填写以 / 开头的路径，不含通配符和查询参数", raw)
		}
		switch p = strings.TrimSuffix(TrapPath(p), "/"); {
		case p == "", p == "/robots.txt", p == "/favicon.ico", p == "/sitemap.xml",
			p == "/.well-known", strings.HasPrefix(p, "/.well-known/"), strings.HasPrefix(p, "/__mogate"):
			return fmt.Errorf("「%.60s」是正常访问会用到的地址，不能设为陷阱", raw)
		}
	}
	return nil
}
