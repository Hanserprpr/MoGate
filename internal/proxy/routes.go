package proxy

import (
	"fmt"
	"maps"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"mogate/internal/engine"
	"mogate/internal/model"
)

type pathTarget struct {
	model.PathRoute
	index      int
	pool       *upstreamPool
	re         *regexp.Regexp
	conditions []condition
	policy     *compiledPolicy
}

func (r *route) compilePaths() error {
	s := r.site
	if err := model.ValidateRoutes(s.Routes); err != nil {
		return err
	}
	if err := model.ValidateErrorTargets(s.Web, s.Routes); err != nil {
		return err
	}
	var web model.WebConfig
	if s.Web != nil {
		web = *s.Web
		r.advanced = true
	}
	if web.BaotaRedirectFirst && (!web.BaotaCompat || s.TLSEnabled || s.ListenPort != 80 ||
		!slices.ContainsFunc(s.Routes, panelRedirectRoute)) {
		return fmt.Errorf("宝塔跳转优先需要 HTTP 80、宝塔兼容模式和 ^~ / 的同域 301 跳转")
	}
	compiledMaps, mapNames, err := compileMaps(web.Maps)
	if err != nil {
		return err
	}
	r.maps = compiledMaps
	if r.modules, err = compileModules(web.Modules); err != nil {
		return err
	}
	names := maps.Clone(mapNames)
	if r.policy, err = compilePolicy(web.HTTPPolicy, names, mapNames); err != nil {
		return err
	}
	// A redirect-only host returns 404 for unmatched requests.
	if len(s.Upstreams) != 0 || len(s.Routes) == 0 && len(web.Rewrites) == 0 {
		if r.pool, err = newUpstreamPool(s); err != nil {
			return err
		}
	}
	for i, rule := range s.Routes {
		if r.pool != nil && rule.Path == "/" && !rule.Exact && !rule.Regex && len(rule.When) == 0 {
			return fmt.Errorf("路径 / 已覆盖默认上游，请移除其中一项")
		}
		t := &pathTarget{PathRoute: rule, policy: r.policy, index: i + 1}
		if rule.Policy != nil {
			t.policy, err = compilePolicy(inheritPolicy(web.HTTPPolicy, rule.Policy), maps.Clone(names), mapNames)
			if err != nil {
				return fmt.Errorf("路径 %q: %w", rule.Path, err)
			}
			r.advanced = true
		}
		t.conditions, err = compileConditions(rule.When, names)
		if err != nil {
			return fmt.Errorf("路径 %q: %w", rule.Path, err)
		}
		groups := 0
		if rule.Regex {
			t.re, err = expression(rule.Path, rule.IgnoreCase)
			if err != nil {
				return err
			}
			groups = t.re.NumSubexp()
		}
		switch {
		case rule.Status != 0:
			if rule.StatusContentType != "" {
				r.advanced = true
			}
		case rule.Redirect != nil:
			if err := checkLocation(rule.Redirect.Location, names, groups, true); err != nil {
				return err
			}
		case rule.App != nil:
			if err := validateApp(rule.App, names); err != nil {
				return err
			}
		case rule.Root != "":
			if t.Index == "" {
				t.Index = "index.html"
			}
		default:
			s.Upstreams = rule.Upstreams
			if t.pool, err = newUpstreamPool(s); err != nil {
				return fmt.Errorf("路径 %q: %w", rule.Path, err)
			}
		}
		if strings.HasPrefix(rule.Path, "@") && !rule.Regex {
			if r.named == nil {
				r.named = make(map[string]*pathTarget)
			}
			if r.named[rule.Path] != nil || len(rule.When) > 0 {
				return fmt.Errorf("命名路径不能重复或包含条件")
			}
			r.named[rule.Path] = t
		}
		r.paths = append(r.paths, t)
	}
	// Stable order preserves the first matching regex and breaks ties for
	// conditional locations. An unconditional literal acts as the fallback.
	slices.SortStableFunc(r.paths, func(a, b *pathTarget) int {
		if a.Regex != b.Regex {
			if a.Regex {
				return 1
			}
			return -1
		}
		if a.Regex {
			return 0
		}
		if a.Exact != b.Exact {
			if a.Exact {
				return -1
			}
			return 1
		}
		if d := len(b.Path) - len(a.Path); d != 0 {
			return d
		}
		if len(a.When) > 0 && len(b.When) == 0 {
			return -1
		}
		if len(b.When) > 0 && len(a.When) == 0 {
			return 1
		}
		return 0
	})
	return nil
}

func (t *pathTarget) needsSlash(uri string) bool {
	return t.AutoSlash && uri == strings.TrimSuffix(t.Path, "/")
}

func withTrailingSlash(u *url.URL) string {
	dest := *u
	dest.Path += "/"
	dest.RawPath, dest.Scheme, dest.Host = u.EscapedPath()+"/", "", ""
	return dest.RequestURI()
}

func (r *route) selectPath(uri string, v *variables) (*pathTarget, error) {
	var prefix *pathTarget
	v.captures = nil
	for _, t := range r.paths {
		var captures []string
		switch {
		case t.Regex:
			captures = t.re.FindStringSubmatch(uri)
			if captures == nil {
				continue
			}
		case prefix != nil || strings.HasPrefix(t.Path, "@"):
			continue
		case t.needsSlash(uri):
			// Exact paths sort first. A slash redirect still honors the
			// configured conditions before it displaces a shorter prefix.
		case t.IgnoreCase:
			if t.Exact && !strings.EqualFold(uri, t.Path) || !t.Exact && !strings.HasPrefix(strings.ToLower(uri), strings.ToLower(t.Path)) {
				continue
			}
		case uri != t.Path && (t.Exact || !strings.HasPrefix(uri, t.Path)):
			continue
		}
		ok, err := matchesAll(t.conditions, v)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		if t.Exact || t.Priority || t.Regex || t.needsSlash(uri) {
			v.captures = captures
			return t, nil
		}
		prefix = t
	}
	return prefix, nil
}

func validRoutePath(uri string) bool {
	return uri == "/" || (strings.HasPrefix(uri, "/") && !strings.ContainsAny(uri, "\\\x00\r\n") &&
		!strings.Contains(uri, "//") && path.Clean(uri) == strings.TrimSuffix(uri, "/"))
}

func localURL(raw string) (*url.URL, error) {
	u, err := url.ParseRequestURI(raw)
	if err != nil || u.IsAbs() || u.Host != "" || !validRoutePath(u.Path) || strings.ContainsAny(raw, "\r\n\x00#") {
		return nil, fmt.Errorf("无效的内部跳转")
	}
	return u, nil
}

func (s *requestState) setRedirect(dest string, code int) error {
	if strings.ContainsAny(dest, "\\\x00\r\n") || len(dest) > maxExpansion {
		return fmt.Errorf("跳转地址无效")
	}
	if strings.HasPrefix(dest, "/") {
		u, err := url.Parse(dest)
		if err != nil || u.Host != "" || strings.HasPrefix(dest, "//") || !validRoutePath(u.Path) {
			return fmt.Errorf("跳转路径无效")
		}
	} else if _, ok := absoluteHTTP(dest); !ok {
		return fmt.Errorf("跳转地址无效")
	}
	s.redirect, s.code = dest, code
	return nil
}

func (s *requestState) rewrite(rules []rewriteRule) (bool, error) {
	for _, rule := range rules {
		if len(rule.Set) > 0 || rule.NginxReturn {
			ok, err := s.runAssignments(rule)
			if err != nil || s.code != 0 {
				return false, err
			}
			if !ok || rule.re == nil {
				continue
			}
		}
		m := rule.re.FindStringSubmatch(s.effective.Path)
		if m == nil {
			continue
		}
		if len(rule.Set) == 0 {
			ok, err := matchesAll(rule.conditions, &s.vars)
			if err != nil {
				return false, err
			}
			if !ok {
				continue
			}
		}
		previous := s.vars.captures
		s.vars.captures = m
		dest, err := s.vars.render(rule.Replacement, true)
		s.vars.captures = previous
		if err != nil {
			return false, err
		}
		if !rule.DropQuery && s.effective.RawQuery != "" && !strings.Contains(dest, "?") {
			dest += "?" + s.effective.RawQuery
		}
		if rule.Code != 0 {
			return false, s.setRedirect(dest, rule.Code)
		}
		u, err := localURL(dest)
		if err != nil {
			return false, err
		}
		s.setEffective(u)
		return rule.Rematch, nil
	}
	return false, nil
}

// Select the destination without changing the public request inspected by
// the WAF. Only the cloned request sent to the content handler gets a new URL.
func (r *route) plan(s *requestState) error {
	s.vars = variables{request: s.request, ip: s.ip, port: r.site.ListenPort}
	s.policy = r.policy
	s.setEffective(s.request.URL)
	if len(r.paths) > 0 || len(r.policy.rewrites) > 0 {
		if !validRoutePath(s.effective.Path) {
			return fmt.Errorf("invalid path")
		}
	}
	if err := s.vars.applyMaps(r.maps); err != nil {
		return err
	}
	if _, err := s.rewrite(r.policy.rewrites); err != nil || s.code != 0 {
		return err
	}
	var named string
	for range 10 {
		t, err := r.selectPath(s.effective.Path, &s.vars)
		if err != nil {
			return err
		}
		if named != "" {
			t = r.named[named]
			s.vars.captures = nil
			named = ""
		}
		s.location = t
		s.policy = r.policy
		// Match at the old regex precedence, before static file resolution or
		// internal fallbacks. Keep the local deny even if detection is bypassed.
		if r.site.Web != nil && r.site.Web.PanelGuard && (t == nil || !t.Exact && !t.Priority) {
			if v := engine.PanelPath(s.effective.Path); v.Action != "" {
				s.panelDeny = v
				s.code = v.StatusCode
				s.location = nil
				return nil
			}
		}
		if t == nil {
			return nil
		}
		s.policy = t.policy
		if t.needsSlash(s.effective.Path) {
			code := t.AutoSlashCode
			if code == 0 {
				code = http.StatusMovedPermanently
			}
			return s.setRedirect(withTrailingSlash(s.effective), code)
		}
		if t.Policy != nil {
			again, err := s.rewrite(t.policy.rewrites)
			if err != nil || s.code != 0 {
				return err
			}
			if again {
				continue
			}
		}
		if t.Status != 0 {
			s.code = t.Status
			return nil
		}
		if t.Redirect != nil {
			dest, err := s.vars.render(t.Redirect.Location, true)
			if err != nil {
				return err
			}
			return s.setRedirect(dest, t.Redirect.Code)
		}
		if t.Root != "" && (len(t.TryFiles) > 0 || len(t.Indexes) > 0 || strings.HasSuffix(strings.ToLower(t.Index), ".php")) {
			fallback := r.tryFile(s, t)
			if fallback != "" {
				if strings.HasPrefix(fallback, "=") {
					s.code, _ = strconv.Atoi(fallback[1:])
					return nil
				}
				if strings.HasPrefix(fallback, "@") {
					named = fallback
					continue
				}
				fallback = strings.TrimSuffix(strings.TrimSuffix(fallback, "?$args"), "?$query_string")
				next, err := localURL(fallback)
				if err != nil {
					return err
				}
				next.RawQuery = s.effective.RawQuery
				s.setEffective(next)
				continue
			}
		}
		return nil
	}
	s.code = http.StatusLoopDetected
	return nil
}

func (r *route) forward(w http.ResponseWriter, req *http.Request, s *requestState) {
	// A rewrite-phase denial ends the request before auth subrequests,
	// CORS preflight, and any fixed body defined by the selected location.
	if s.earlyStatus {
		http.Error(w, http.StatusText(s.code), s.code)
		return
	}
	if !r.authorize(w, req, s) {
		return
	}
	if s.code != 0 {
		if s.redirect != "" {
			http.Redirect(w, req, s.redirect, s.code)
		} else if t := s.location; t != nil && t.Status == s.code && t.StatusContentType != "" {
			s.fixedResponse = t
			w.WriteHeader(s.code)
		} else {
			http.Error(w, http.StatusText(s.code), s.code)
		}
		return
	}
	req.URL = s.effective
	t := s.location
	if t != nil && t.Root != "" {
		r.serveStatic(w, req, t)
		return
	}
	if t == nil && r.pool == nil {
		http.NotFound(w, req)
		return
	}
	if s.policy.Proxy.Buffering == "off" {
		rp := *r.proxy
		rp.FlushInterval = -1
		rp.ServeHTTP(w, req)
		return
	}
	r.proxy.ServeHTTP(w, req)
}

func (r *route) rewriteTarget(p *httputil.ProxyRequest, ip string) origin {
	s, _ := p.In.Context().Value(requestKey{}).(*requestState)
	if s != nil && s.location != nil && s.location.App != nil {
		p.Out.URL.Scheme, p.Out.URL.Host = "http", "application.local"
		return origin{}
	}
	pool := r.pool
	if s != nil && s.location != nil {
		pool = s.location.pool
	}
	node := pool.selectNode(p.In, ip)
	if s != nil {
		s.useNode(pool, node)
	}
	setTarget(p, s, node)
	return node
}

func setTarget(p *httputil.ProxyRequest, s *requestState, node origin) {
	p.SetURL(node.target)
	if s == nil || s.location == nil || !s.location.StripPrefix || !strings.HasPrefix(p.In.URL.Path, s.location.Path) {
		return
	}
	t := s.location
	// Consume the escaped form of exactly the matched prefix.
	base := node.target
	if base.Path == "" {
		base = &url.URL{Path: "/"}
	}
	escaped := p.In.URL.EscapedPath()
	for i := 0; i < len(t.Path); i++ {
		if escaped[0] == '%' {
			escaped = escaped[3:]
		} else {
			escaped = escaped[1:]
		}
	}
	p.Out.URL.Path = base.Path + p.In.URL.Path[len(t.Path):]
	p.Out.URL.RawPath = base.EscapedPath() + escaped
}
