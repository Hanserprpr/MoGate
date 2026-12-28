package proxy

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestWebCacheStaleAndIdentity(t *testing.T) {
	m, _ := setup(t)
	var status atomic.Int32
	status.Store(200)
	site := siteFor(t, localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/strict" {
			w.Header().Set("Cache-Control", "must-revalidate, max-age=60")
		}
		w.WriteHeader(int(status.Load()))
		io.WriteString(w, r.Header.Get("X-Tenant"))
	}))
	site.Web = &model.WebConfig{HTTPPolicy: model.HTTPPolicy{Cache: &model.ProxyCache{TTL: 60, Stale: 600}, RequestHeaders: []model.HeaderRule{{Name: "X-Tenant", Value: "$http_x_group"}}}}
	load(t, m, site)
	get := func(path, group, want string, code int) {
		t.Helper()
		h, b := fetchPath(t, site, "GET", path, code, "X-Group", group)
		if h.Get("X-MoGate-Cache") != want || b != group {
			t.Fatalf("unexpected cache representation: %q %#v", b, h)
		}
	}
	get("/public", "a", "MISS", 200)
	get("/public", "a", "HIT", 200)
	get("/public", "b", "MISS", 200)
	get("/strict", "a", "MISS", 200)
	c := (*m.routes.Load())[endpoint{port: site.ListenPort}].only.policy.cache
	c.mu.Lock()
	for _, el := range c.items {
		e := el.Value.(*cacheEntry)
		delta := e.expires.Sub(time.Now()) + time.Second
		e.expires = e.expires.Add(-delta)
		e.until = e.until.Add(-delta)
	}
	c.mu.Unlock()
	status.Store(503)
	get("/public", "a", "STALE", 200)
	get("/strict", "a", "MISS", 503)
	status.Store(404)
	get("/public", "a", "MISS", 404)
	status.Store(502)
	get("/public", "a", "MISS", 502)
	get("/public", "b", "STALE", 200)
	if stats := m.SiteCache(site.ID, false); stats.Stale != 2 {
		t.Fatal(stats)
	}
	for _, hdr := range []string{"X-Api-Key", "X-Auth-Token"} {
		h, _ := fetchPath(t, site, "GET", "/public", 502, hdr, "test")
		if h.Get("X-MoGate-Cache") != "BYPASS" {
			t.Fatal(h)
		}
	}
}

func TestWebPurgeDuringFill(t *testing.T) {
	m, _ := setup(t)
	site := siteFor(t, "http://127.0.0.1:1")
	site.Web = &model.WebConfig{HTTPPolicy: model.HTTPPolicy{Cache: &model.ProxyCache{TTL: 60}}}
	load(t, m, site)
	c := (*m.routes.Load())[endpoint{port: site.ListenPort}].only.policy.cache
	lookup := c.lookup(t.Context(), "inflight")
	resp := &http.Response{StatusCode: 200, ContentLength: 5, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("value"))}
	c.capture(resp, "inflight", &lookup)
	m.SiteCache(site.ID, true)
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if stats := m.SiteCache(site.ID, false); stats != (CacheStats{}) {
		t.Fatalf("purged entry was restored: %+v", stats)
	}
}

func TestWebCacheReloadIsolation(t *testing.T) {
	m, _ := setup(t)
	var count atomic.Int32
	up := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		io.WriteString(w, r.URL.Path)
	})
	site := siteFor(t, up)
	site.Web = &model.WebConfig{HTTPPolicy: model.HTTPPolicy{Cache: &model.ProxyCache{TTL: 60}}}
	site.Routes = []model.PathRoute{{Path: "/assets/", Upstreams: []model.Upstream{{URL: up}}, Policy: &model.HTTPPolicy{Cache: &model.ProxyCache{TTL: 120}}}}
	load(t, m, site)
	check := func(want string) {
		t.Helper()
		for _, p := range []string{"/home", "/assets/a"} {
			h, body := fetchPath(t, site, "GET", p, 200)
			if body != p || h.Get("X-MoGate-Cache") != want {
				t.Fatal(p, h, body)
			}
		}
	}
	check("MISS")
	other := siteFor(t, up)
	other.ID = "two"
	load(t, m, site, other)
	check("HIT")
	if count.Load() != 2 || m.SiteCache(other.ID, false).Entries != 0 {
		t.Fatal(count.Load())
	}
	site.Web.ResponseHeaders = []model.HeaderRule{{Name: "X-New", Value: "yes"}}
	load(t, m, site, other)
	check("MISS")
	m.SiteCache(site.ID, true)
	check("MISS")
}

func TestWebConcurrentReloadAndPurge(t *testing.T) {
	const clients = 8
	m, _ := setup(t)
	m.bindHost = "127.0.0.1"
	ready, release := make(chan struct{}, clients), make(chan struct{})
	up := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		ready <- struct{}{}
		select {
		case <-release:
			io.WriteString(w, r.Header.Get("X-Tenant"))
		case <-r.Context().Done():
		}
	})
	site := siteFor(t, up)
	site.Web = &model.WebConfig{HTTPPolicy: model.HTTPPolicy{
		Cache:          &model.ProxyCache{TTL: 60},
		RequestHeaders: []model.HeaderRule{{Name: "X-Tenant", Value: "$http_x_group"}},
	}}
	load(t, m, site)
	client := &http.Client{Timeout: 10 * time.Second}
	results := make(chan error, clients)
	for i := range clients {
		tenant := fmt.Sprint(i)
		req, err := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d/shared", site.ListenPort), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = site.Domains[0]
		req.Header.Set("X-Group", tenant)
		go func() {
			resp, err := client.Do(req)
			if err == nil {
				defer resp.Body.Close()
				var data []byte
				data, err = io.ReadAll(resp.Body)
				if err == nil && (resp.StatusCode != 200 || string(data) != tenant) {
					err = fmt.Errorf("tenant %s got %d %q", tenant, resp.StatusCode, data)
				}
			}
			results <- err
		}()
	}
	// Hold every origin response until the route has been reloaded and
	// the reused cache purged. No old writer may repopulate that cache.
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	func() {
		defer close(release)
		for range clients {
			select {
			case <-ready:
			case <-deadline.C:
				t.Fatal("not all requests reached the upstream")
			}
		}
		before := (*m.routes.Load())[endpoint{port: site.ListenPort}].only.policy.cache
		load(t, m, site)
		if (*m.routes.Load())[endpoint{port: site.ListenPort}].only.policy.cache != before {
			t.Fatal("unchanged site lost its cache during reload")
		}
		m.SiteCache(site.ID, true)
	}()
	for range clients {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	if got := m.SiteCache(site.ID, false); got != (CacheStats{}) {
		t.Fatalf("in-flight response survived purge: %+v", got)
	}
}

func TestCacheSharedRevalidationAndExpires(t *testing.T) {
	cfg := model.ProxyCache{TTL: 300, Stale: 90}
	h := http.Header{"Cache-Control": {"public, s-maxage=60"}, "Age": {"20"}}
	if ttl, stale, age := cacheTTL(h, cfg); ttl != 40 || stale != 0 || age != 20 {
		t.Fatalf("s-maxage: ttl=%d stale=%d age=%d", ttl, stale, age)
	}
	h.Del("Cache-Control")
	h.Set("Expires", time.Now().Add(60*time.Second).UTC().Format(http.TimeFormat))
	if ttl, stale, age := cacheTTL(h, cfg); ttl < 55 || ttl > 60 || stale != cfg.Stale || age != 20 {
		t.Fatalf("absolute expiration: ttl=%d stale=%d age=%d", ttl, stale, age)
	}
}
