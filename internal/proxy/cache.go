package proxy

import (
	"bytes"
	"container/list"
	"context"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"mogate/internal/model"
)

type CacheStats struct {
	Entries int    `json:"entries"`
	Bytes   int64  `json:"bytes"`
	Hits    uint64 `json:"hits"`
	Misses  uint64 `json:"misses"`
	Stale   uint64 `json:"stale"`
}

type responseCache struct {
	mu         sync.Mutex
	cfg        model.ProxyCache
	stats      CacheStats
	lru        list.List
	items      map[string]*list.Element
	generation uint64
	fills      map[string]chan struct{}
}

type cacheEntry struct {
	key                    string
	header                 http.Header
	body                   []byte
	size                   int64
	stored, expires, until time.Time
	age                    int
}

func newResponseCache(cfg model.ProxyCache) *responseCache {
	if cfg.MaxMB == 0 {
		cfg.MaxMB = 32
	}
	if cfg.ObjectKB == 0 {
		cfg.ObjectKB = 1024
	}
	return &responseCache{cfg: cfg, items: make(map[string]*list.Element)}
}

func (c *responseCache) remove(el *list.Element) {
	entry := el.Value.(*cacheEntry)
	c.stats.Bytes -= entry.size
	delete(c.items, entry.key)
	c.lru.Remove(el)
}

func (c *responseCache) store(entry *cacheEntry, generation uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	limit := int64(c.cfg.MaxMB) << 20
	if generation != c.generation || entry.size > limit {
		return
	}
	if el := c.items[entry.key]; el != nil {
		c.remove(el)
	}
	for c.stats.Bytes+entry.size > limit || c.lru.Len() >= 16384 {
		c.remove(c.lru.Back())
	}
	c.stats.Bytes += entry.size
	c.items[entry.key] = c.lru.PushFront(entry)
}

type cacheLookup struct {
	fresh, stale *cacheEntry
	gen          uint64
	finish       func()
}

func (l *cacheLookup) release() {
	if l.finish != nil {
		l.finish()
	}
}

// Only wait for a complete, cacheable entry. Never hand out the leader's
// response directly: it may be private, partial or a streaming response.
func (c *responseCache) lookup(ctx context.Context, key string) cacheLookup {
	c.mu.Lock()
	defer c.mu.Unlock()
	l := cacheLookup{gen: c.generation}
	if done := c.fills[key]; done != nil {
		c.mu.Unlock()
		select {
		case <-done:
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
		c.mu.Lock()
		// A purge separates both the old writer and its waiters from new fills.
		if ctx.Err() != nil || l.gen != c.generation {
			return l
		}
	}
	if el := c.items[key]; el != nil {
		entry := el.Value.(*cacheEntry)
		now := time.Now()
		if now.Before(entry.expires) {
			c.stats.Hits++
			c.lru.MoveToFront(el)
			l.fresh = entry
			return l
		}
		if now.Before(entry.until) {
			l.stale = entry
		} else {
			c.remove(el)
		}
	}
	c.stats.Misses++
	if c.cfg.SmartTTL > 0 && len(c.fills) < 1024 && c.fills[key] == nil {
		if c.fills == nil {
			c.fills = make(map[string]chan struct{})
		}
		done := make(chan struct{})
		c.fills[key] = done
		l.finish = func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.fills[key] == done {
				delete(c.fills, key)
				close(done)
			}
		}
	}
	return l
}

// A fresh non-error response, even a private one or a 404, supersedes
// stale content. Do not race a newer successful fill from another request.
func (c *responseCache) staleResponse(old *cacheEntry, failure bool, gen uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	el := c.items[old.key]
	if c.generation != gen || el == nil || el.Value != old {
		return false
	}
	if failure && time.Now().Before(old.until) {
		c.stats.Stale++
		return true
	}
	c.remove(el)
	return false
}

func (e *cacheEntry) response(req *http.Request) *http.Response {
	h := e.header.Clone()
	h.Set("Age", strconv.Itoa(e.age+int(time.Since(e.stored)/time.Second)))
	return &http.Response{Request: req, Header: h, StatusCode: 200, Status: "200 OK", Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Body: io.NopCloser(bytes.NewReader(e.body)), ContentLength: int64(len(e.body))}
}

// Preserve hot entries on unrelated configuration changes. The entire
// normalized site must match, including ordered locations, routing and auth.
// Any change to this site creates independent cold caches instead.
func (r *route) retainCaches(old *route) {
	if old == nil || r.dataDir != old.dataDir || !reflect.DeepEqual(old.site, r.site) {
		return
	}
	r.policy.cache = old.policy.cache
	for i, t := range r.paths {
		t.policy.cache = old.paths[i].policy.cache
	}
}

func (c *responseCache) clearLocked() {
	clear(c.items)
	for _, done := range c.fills {
		close(done)
	}
	clear(c.fills)
	c.lru.Init()
	c.generation++
	c.stats = CacheStats{}
}

func (m *Manager) SiteCache(siteID string, clearAll bool) CacheStats {
	seen := make(map[*responseCache]bool)
	var stats CacheStats
	visit := func(c *responseCache) {
		if c == nil || seen[c] {
			return
		}
		seen[c] = true
		c.mu.Lock()
		defer c.mu.Unlock()
		if clearAll {
			c.clearLocked()
		}
		stats.Entries += c.lru.Len()
		stats.Bytes += c.stats.Bytes
		stats.Hits += c.stats.Hits
		stats.Misses += c.stats.Misses
		stats.Stale += c.stats.Stale
	}
	for _, v := range *m.routes.Load() {
		for _, r := range v.byName {
			if r.site.ID != siteID {
				continue
			}
			visit(r.policy.cache)
			for _, t := range r.paths {
				visit(t.policy.cache)
			}
			break
		}
	}
	return stats
}

func cacheKey(req *http.Request, s *requestState, site model.Site) string {
	c := s.policy.cache
	if c == nil || s.roomPass || req.Method != "GET" || req.ContentLength != 0 || req.Body != nil && req.Body != http.NoBody ||
		site.AuthGate.Enabled || s.policy.Auth != nil || site.DLP.Enabled || site.DynamicEncrypt.Enabled ||
		site.Web != nil && site.Web.ClientCAPEM != "" ||
		site.LBStrategy == "sticky" || s.pool == nil || s.node.echo || s.policy.Proxy.Buffering == "off" {
		return ""
	}
	for _, name := range []string{"Authorization", "Proxy-Authorization", "Cookie", "X-API-Key", "X-Auth-Token", "X-Access-Token", "Range", "If-None-Match", "If-Modified-Since", "If-Match", "If-Unmodified-Since", "Upgrade", "Pragma"} {
		if len(req.Header.Values(name)) > 0 || len(s.request.Header.Values(name)) > 0 {
			return ""
		}
	}
	// Neither a request header rewrite nor an unsupported client freshness
	// constraint should cause smart mode to serve an unwanted cached copy.
	if c.cfg.SmartTTL > 0 {
		if requiresOrigin(s.request.Header) || requiresOrigin(req.Header) {
			return ""
		}
	} else {
		for _, line := range req.Header.Values("Cache-Control") {
			lower := strings.ToLower(line)
			if strings.Contains(lower, "no-cache") || strings.Contains(lower, "no-store") || strings.Contains(lower, "max-age=0") {
				return ""
			}
		}
	}
	suffix, err := s.vars.expand(c.cfg.Key)
	if err != nil {
		return ""
	}
	// A configured header may depend on a request argument, a map, or a
	// tenant-specific header. Include the final value after all operations.
	var variants strings.Builder
	for _, rule := range s.policy.RequestHeaders {
		fmt.Fprintf(&variants, "%q=%q;", rule.Name, req.Header.Values(rule.Name))
		if variants.Len() > 16<<10 {
			return ""
		}
	}
	// A user key adds a dimension. It may never drop the authority, original
	// URI, selected location or representation from the isolation boundary.
	location := 0
	if s.location != nil {
		location = s.location.index
	}
	key := fmt.Sprintf("%q|%q|%d|%q|%q|%q|%q|%q|%q|%q|%q", s.request.Host, s.request.URL.RequestURI(), location,
		req.Host, req.URL.RequestURI(), req.Header.Values("Accept-Encoding"), req.Header.Values("Accept"), req.Header.Values("Accept-Language"),
		req.Header.Values("Origin"), s.vars.value("scheme"), suffix) + "|" + variants.String()
	if len(key) > 16<<10 {
		return ""
	}
	return key
}

func cacheTTL(h http.Header, cfg model.ProxyCache) (ttl, stale, age int) {
	if cfg.SmartTTL > 0 {
		return smartCacheTTL(h, cfg, time.Now())
	}
	ttl, stale = cfg.TTL, cfg.Stale
	age, err := strconv.Atoi(h.Get("Age"))
	if err != nil && h.Get("Age") != "" || age < 0 || age > 31536000 {
		return 0, 0, 0
	}
	for _, line := range h.Values("Cache-Control") {
		for token := range strings.SplitSeq(strings.ToLower(line), ",") {
			name, value, _ := strings.Cut(strings.TrimSpace(token), "=")
			switch strings.TrimSpace(name) {
			case "private", "no-cache", "no-store":
				return 0, 0, 0
			case "must-revalidate", "proxy-revalidate":
				stale = 0
			case "max-age", "s-maxage":
				// For shared caches s-maxage implies proxy-revalidate.
				if strings.TrimSpace(name) == "s-maxage" {
					stale = 0
				}
				n, err := strconv.Atoi(strings.Trim(strings.TrimSpace(value), `"`))
				if err != nil || n <= 0 {
					return 0, 0, 0
				}
				ttl = min(ttl, n)
			}
		}
	}
	// Age reduces relative lifetimes. Expires is already an absolute time.
	ttl -= age
	if exp := h.Get("Expires"); exp != "" {
		t, err := http.ParseTime(exp)
		if err != nil {
			return 0, 0, 0
		}
		ttl = min(ttl, int(time.Until(t)/time.Second))
	}
	return ttl, stale, age
}

func (c *responseCache) capture(resp *http.Response, key string, l *cacheLookup) {
	// A request that timed out waiting must not overwrite a concurrent fill.
	if c.cfg.SmartTTL > 0 && l.finish == nil {
		return
	}
	limit := min(c.cfg.ObjectKB<<10, c.cfg.MaxMB<<20)
	h := resp.Header
	if resp.StatusCode != 200 || resp.ContentLength > int64(limit) || len(h.Values("Set-Cookie")) != 0 || h.Get("Content-Range") != "" ||
		h.Get("WWW-Authenticate") != "" || h.Get("Pragma") != "" || len(resp.Trailer) > 0 || h.Get("Trailer") != "" ||
		strings.HasPrefix(strings.ToLower(h.Get("Content-Type")), "text/event-stream") {
		return
	}
	for _, line := range h.Values("Vary") {
		for k := range strings.SplitSeq(strings.ToLower(line), ",") {
			switch strings.TrimSpace(k) {
			case "accept-encoding", "accept", "accept-language", "origin":
			default:
				return
			}
		}
	}
	ttl, stale, age := cacheTTL(h, c.cfg)
	if ttl <= 0 {
		return
	}
	now := time.Now()
	entry := &cacheEntry{key: key, header: h.Clone(), stored: now, age: age, expires: now.Add(time.Duration(ttl) * time.Second), until: now.Add(time.Duration(ttl+stale) * time.Second)}
	// Node and many HTTP/1.1 servers explicitly advertise persistence.
	// Never replay transport metadata. Decline unknown extension tokens
	// rather than risk treating a nominated end-to-end header as reusable.
	for _, line := range h.Values("Connection") {
		for token := range strings.SplitSeq(line, ",") {
			switch strings.ToLower(strings.TrimSpace(token)) {
			case "keep-alive", "close":
			default:
				return
			}
		}
	}
	for _, name := range []string{"Connection", "Keep-Alive", "Proxy-Connection", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Transfer-Encoding", "Upgrade"} {
		entry.header.Del(name)
	}
	size := len(key) + 512
	for k, values := range h {
		size += len(k) + 64
		for _, v := range values {
			size += len(v) + 32
		}
	}
	entry.size = int64(size)
	gen := l.gen
	resp.Body = &cacheBody{ReadCloser: resp.Body, limit: limit, finish: l.finish, commit: func(data []byte) {
		if resp.ContentLength >= 0 && int64(len(data)) != resp.ContentLength || len(resp.Trailer) > 0 {
			return
		}
		entry.body = bytes.Clone(data)
		entry.size += int64(len(data))
		c.store(entry, gen)
	}}
	l.finish = nil // the body now owns completion until EOF, error or Close
}

type cacheBody struct {
	io.ReadCloser
	data   bytes.Buffer
	limit  int
	commit func([]byte)
	finish func()
}

func (b *cacheBody) Close() error {
	if b.finish != nil {
		b.finish()
	}
	return b.ReadCloser.Close()
}

func (b *cacheBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if b.commit != nil {
		if n+b.data.Len() > b.limit {
			b.commit = nil
			b.data = bytes.Buffer{}
		} else {
			b.data.Write(p[:n])
			if err == io.EOF {
				b.commit(b.data.Bytes())
				b.commit = nil
			}
		}
		if b.finish != nil && (err != nil || b.commit == nil) {
			b.commit = nil
			b.finish()
		}
	}
	return n, err
}
