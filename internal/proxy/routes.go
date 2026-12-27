package proxy

import (
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"slices"
	"strings"

	"mogate/internal/model"
)

type pathTarget struct {
	model.PathRoute
	pool *upstreamPool
}

func (r *route) compilePaths() error {
	s := r.site
	if err := model.ValidateRoutes(s.Routes); err != nil {
		return err
	}
	if len(s.Upstreams) != 0 || len(s.Routes) == 0 {
		pool, err := newUpstreamPool(s)
		if err != nil {
			return err
		}
		r.pool = pool
	}
	for _, rule := range s.Routes {
		if r.pool != nil && rule.Path == "/" && !rule.Exact {
			return fmt.Errorf("路径 / 已覆盖默认上游，请移除其中一项")
		}
		t := &pathTarget{PathRoute: rule}
		if rule.Root == "" {
			s.Upstreams = rule.Upstreams
			pool, err := newUpstreamPool(s)
			if err != nil {
				return fmt.Errorf("路径 %q: %w", rule.Path, err)
			}
			t.pool = pool
		} else if t.Index == "" {
			t.Index = "index.html"
		}
		r.paths = append(r.paths, t)
	}
	slices.SortFunc(r.paths, func(a, b *pathTarget) int {
		if a.Exact != b.Exact {
			if a.Exact {
				return -1
			}
			return 1
		}
		return len(b.Path) - len(a.Path)
	})
	return nil
}

func (r *route) matchPath(uri string) *pathTarget {
	for _, t := range r.paths {
		if uri == t.Path || (!t.Exact && strings.HasPrefix(uri, t.Path)) {
			return t
		}
	}
	return nil
}

// Reject ambiguous paths instead of changing the path after WAF inspection.
func validRoutePath(uri string) bool {
	return uri == "/" || (strings.HasPrefix(uri, "/") && !strings.ContainsAny(uri, "\\\x00") &&
		!strings.Contains(uri, "//") && path.Clean(uri) == strings.TrimSuffix(uri, "/"))
}

func (r *route) forward(w http.ResponseWriter, req *http.Request, state *requestState) {
	if len(r.paths) != 0 {
		if !validRoutePath(req.URL.Path) {
			http.Error(w, "Invalid path", http.StatusBadRequest)
			return
		}
		state.location = r.matchPath(req.URL.Path)
		if state.location != nil && state.location.Root != "" {
			r.serveStatic(w, req, state.location)
			return
		}
		if state.location == nil && r.pool == nil {
			http.NotFound(w, req)
			return
		}
	}
	r.proxy.ServeHTTP(w, req)
}

func (r *route) rewriteTarget(p *httputil.ProxyRequest, ip string) origin {
	state, _ := p.In.Context().Value(requestKey{}).(*requestState)
	if state == nil || state.location == nil {
		node := r.pool.pick(ip)
		p.SetURL(node.target)
		return node
	}
	t := state.location
	node := t.pool.pick(ip)
	p.SetURL(node.target)
	if t.StripPrefix {
		// A proxy_pass URI replaces precisely the matched bytes. Joining
		// with a slash here would change the meaning of a trailing slash.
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
	return node
}
