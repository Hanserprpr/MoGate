// Package apishield matches declared HTTP routes and tracks bounded passive inventory.
package apishield

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"mogate/internal/model"
)

const MaxEndpoints = 2000
const maxPath = 512

var openAPIVersion = regexp.MustCompile(`^3[.]0[.][0-9]+$`)
var identifier = regexp.MustCompile(`^(?:[0-9]+|(?i:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}))$`)
var param = regexp.MustCompile(`^(?:[{][^{}]+[}]|:[a-zA-Z_][a-zA-Z0-9_]*)$`)

func Normalize(p string) string {
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		if identifier.MatchString(seg) {
			parts[i] = ":id"
		}
	}
	return strings.Join(parts, "/")
}

func Parse(s *model.APISchema) error {
	if s.Action == "" {
		s.Action = "block"
	}
	if s.Action != "block" && s.Action != "observe" {
		return fmt.Errorf("invalid schema action")
	}
	if strings.TrimSpace(s.RawSpec) != "" {
		var doc struct {
			OpenAPI string                                `json:"openapi"`
			Paths   map[string]map[string]json.RawMessage `json:"paths"`
		}
		if json.Unmarshal([]byte(s.RawSpec), &doc) != nil || !openAPIVersion.MatchString(doc.OpenAPI) || doc.Paths == nil {
			return fmt.Errorf("expected OpenAPI 3.0 JSON with paths")
		}
		s.Routes = nil
		for p, ops := range doc.Paths {
			if !strings.HasPrefix(p, "/") || ops == nil {
				return fmt.Errorf("invalid OpenAPI path item")
			}
			for op, data := range ops {
				if !validMethod(strings.ToUpper(op)) {
					if op == "$ref" {
						return fmt.Errorf("resolve OpenAPI path references before upload")
					}
					continue
				}
				if len(data) == 0 || data[0] != '{' {
					return fmt.Errorf("invalid OpenAPI operation")
				}
				s.Routes = append(s.Routes, model.APIRoute{Method: op, Path: p})
			}
		}
	}
	if len(s.Routes) > 10000 {
		return fmt.Errorf("too many routes")
	}
	for i := range s.Routes {
		r := &s.Routes[i]
		r.Method = strings.ToUpper(r.Method)
		if !validMethod(r.Method) || len(r.Path) > maxPath || !strings.HasPrefix(r.Path, "/") || strings.ContainsAny(r.Path, "?#\x00\r\n") {
			return fmt.Errorf("invalid route")
		}
		parts := strings.Split(r.Path, "/")
		for j, seg := range parts {
			if param.MatchString(seg) {
				parts[j] = ":id"
			} else if strings.ContainsAny(seg, "{}") {
				return fmt.Errorf("invalid path parameter")
			}
		}
		r.Path = strings.Join(parts, "/")
	}
	slices.SortFunc(s.Routes, func(a, b model.APIRoute) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Method, b.Method))
	})
	s.Routes = slices.Compact(s.Routes)
	if s.Routes == nil {
		s.Routes = []model.APIRoute{}
	}
	return nil
}

func validMethod(m string) bool {
	switch m {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE":
		return true
	}
	return false
}

type node struct {
	children map[string]*node
	methods  map[string]bool
}

func (n *node) matches(method string, parts []string) bool {
	if n == nil {
		return false
	}
	if len(parts) == 0 {
		return n.methods[method]
	}
	seg := parts[0]
	return n.children[seg].matches(method, parts[1:]) || seg != "" && seg != ":id" && n.children[":id"].matches(method, parts[1:])
}

type schema struct {
	strict bool
	action string
	root   node
}
type Shield map[string]*schema

func Compile(schemas []model.APISchema) (Shield, error) {
	out := Shield{}
	for _, s := range schemas {
		s.Routes = slices.Clone(s.Routes)
		if err := Parse(&s); err != nil {
			return nil, err
		}
		c := &schema{strict: s.Enabled && s.StrictMode, action: s.Action}
		for _, r := range s.Routes {
			n := &c.root
			for part := range strings.SplitSeq(strings.TrimPrefix(r.Path, "/"), "/") {
				if n.children == nil {
					n.children = map[string]*node{}
				}
				if n.children[part] == nil {
					n.children[part] = &node{}
				}
				n = n.children[part]
			}
			if n.methods == nil {
				n.methods = map[string]bool{}
			}
			n.methods[r.Method] = true
		}
		out[s.SiteID] = c
	}
	return out, nil
}
func (s *schema) match(method, p string) bool {
	return s != nil && len(p) <= maxPath && s.root.matches(method, strings.Split(strings.TrimPrefix(p, "/"), "/"))
}
func (s *schema) scoped(p string) bool {
	if p == "/api" || strings.HasPrefix(p, "/api/") {
		return true
	}
	first, _, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	return s != nil && (s.root.children[first] != nil || s.root.children[":id"] != nil)
}
func (h Shield) Detect(site model.Site, r *http.Request, _ string, except func(string) bool) model.Verdict {
	s := h[site.ID]
	if s == nil || !s.strict {
		return model.Verdict{}
	}
	p := r.URL.Path
	if !(s.scoped(p) || s.scoped(path.Clean(p))) || s.match(r.Method, p) || except != nil && except("shadow-api") {
		return model.Verdict{}
	}
	return model.Verdict{Engine: "apishield", AttackType: "ShadowAPI", RuleID: "shadow-api", RuleMsg: "未声明的 API 路径或方法", Action: s.action, StatusCode: 403}
}

type Endpoint struct {
	SiteID       string    `json:"site_id"`
	SiteName     string    `json:"site_name"`
	Method       string    `json:"method"`
	PathTemplate string    `json:"path_template"`
	Requests     uint64    `json:"requests"`
	Blocked      uint64    `json:"blocked"`
	LastStatus   int       `json:"last_status"`
	InSchema     bool      `json:"in_schema"`
	Shadow       bool      `json:"shadow"`
	LastSeen     time.Time `json:"last_seen"`
}
type Registry struct {
	mu    sync.Mutex
	sites map[string]map[model.APIRoute]*Endpoint
}

func (reg *Registry) Retain(sites []model.Site) {
	keep := map[string]bool{}
	for _, v := range sites {
		if v.NodeID == "" || v.NodeID == "local" || v.NodeID == "*" {
			keep[v.ID] = true
		}
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	for id := range reg.sites {
		if !keep[id] {
			delete(reg.sites, id)
		}
	}
}
func (reg *Registry) Record(site model.Site, method, p string, status int, blocked bool) {
	if len(p) > maxPath || len(method) > 32 || !strings.HasPrefix(p, "/") {
		return
	}
	key := model.APIRoute{Method: method, Path: Normalize(p)}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if reg.sites == nil {
		reg.sites = make(map[string]map[model.APIRoute]*Endpoint)
	}
	entries := reg.sites[site.ID]
	if entries == nil {
		entries = make(map[model.APIRoute]*Endpoint)
		reg.sites[site.ID] = entries
	}
	e := entries[key]
	if e == nil {
		if len(entries) >= MaxEndpoints {
			return
		}
		key.Method = strings.Clone(key.Method)
		e = &Endpoint{SiteID: site.ID, Method: key.Method, PathTemplate: key.Path}
		entries[key] = e
	}
	e.SiteName = site.Name
	e.Requests++
	if blocked {
		e.Blocked++
	}
	e.LastStatus = status
	e.LastSeen = time.Now().UTC()
}
func (reg *Registry) List(h Shield, site, q string, shadowOnly bool) ([]Endpoint, int) {
	entries := []Endpoint{}
	reg.mu.Lock()
	for id, m := range reg.sites {
		if site != "" && site != id {
			continue
		}
		for _, e := range m {
			entries = append(entries, *e)
		}
	}
	reg.mu.Unlock()
	return h.Filter(entries, q, shadowOnly)
}

// Filter reclassifies a detached inventory against the current policy.
func (h Shield) Filter(entries []Endpoint, q string, shadowOnly bool) ([]Endpoint, int) {
	q = strings.ToLower(q)
	out := entries[:0]
	count := 0
	for _, e := range entries {
		if q != "" && !strings.Contains(strings.ToLower(e.Method+" "+e.PathTemplate+" "+e.SiteName), q) {
			continue
		}
		e.InSchema = h[e.SiteID].match(e.Method, e.PathTemplate)
		e.Shadow = !e.InSchema
		if e.Shadow {
			count++
		} else if shadowOnly {
			continue
		}
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b Endpoint) int { return b.LastSeen.Compare(a.LastSeen) })
	return out, count
}
