package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"mogate/internal/model"
)

func TestSmartCacheFreshness(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	at := func(seconds int) string { return now.Add(time.Duration(seconds) * time.Second).Format(http.TimeFormat) }
	cfg := model.ProxyCache{SmartTTL: 120, Stale: 15}
	for _, tc := range []struct {
		cc, age, date, expires string
		ttl, stale             int
	}{
		{"", "", "", "", 0, 0},
		{"public", "", "", "", 0, 0},
		{"max-age=300", "", "", "", 120, 15},
		{"public, max-age=30", "7", at(-12), "", 18, 15},
		{"max-age=30, S-MaxAge=80", "10", "", "", 70, 0},
		{"max-age=60, s-maxage=0", "", "", "", 0, 0},
		{"max-age=60", "60", "", "", 0, 0},
		{"must-revalidate, max-age=60", "", "", "", 60, 0},
		{"proxy-revalidate", "", at(-1), at(30), 30, 0},
		{"", "15", at(-5), at(30), 20, 15},
		{"", "", "", at(-1), 0, 0},
		{"private, max-age=30", "", "", "", 0, 0},
		{"no-store, max-age=30", "", "", "", 0, 0},
		{"no-cache", "", "", at(10), 0, 0},
		{"max-age=NaN", "", "", at(30), 0, 0},
		{"max-age=20, max-age=30", "", "", "", 0, 0},
		{"max-age=20", "-1", "", "", 0, 0},
		{"max-age=20", "", "invalid", "", 0, 0},
		{`ext="foo,max-age=2,bar"`, "", "", "", 0, 0},
		{`max-age="60"`, "", "", "", 60, 15},
	} {
		h := http.Header{}
		for k, v := range map[string]string{"Cache-Control": tc.cc, "Age": tc.age, "Date": tc.date, "Expires": tc.expires} {
			if v != "" {
				h.Set(k, v)
			}
		}
		ttl, stale, _ := smartCacheTTL(h, cfg, now)
		if ttl != tc.ttl || stale != tc.stale {
			t.Errorf("%v: got %d/%d, want %d/%d", h, ttl, stale, tc.ttl, tc.stale)
		}
	}
}

func TestSmartCachePolicy(t *testing.T) {
	for _, cfg := range []model.ProxyCache{{TTL: 10, SmartTTL: 5}, {SmartTTL: -1}, {SmartTTL: 31536001}} {
		if _, err := compilePolicy(model.HTTPPolicy{Cache: &cfg}, nil, nil); err == nil {
			t.Errorf("accepted %+v", cfg)
		}
	}
	m, _ := setup(t)
	var calls atomic.Int32
	up := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/public", "/off", "/inherit", "/smart":
			w.Header().Set("Cache-Control", "public, max-age=120")
		case "/cookie":
			w.Header().Set("Cache-Control", "max-age=120")
			w.Header().Set("Set-Cookie", "example=one")
		case "/variant":
			w.Header().Set("Cache-Control", "max-age=120")
			w.Header().Set("Vary", "X-Other")
		case "/private":
			w.Header().Set("Cache-Control", "private, max-age=120")
		}
		fmt.Fprint(w, calls.Add(1))
	})
	s := siteFor(t, up)
	s.Web = &model.WebConfig{HTTPPolicy: model.HTTPPolicy{Cache: &model.ProxyCache{SmartTTL: 60}}}
	for path, cfg := range map[string]model.ProxyCache{"/fixed": {TTL: 60}, "/off": {}, "/smart": {SmartTTL: 30}} {
		s.Routes = append(s.Routes, model.PathRoute{Path: path, Exact: true, Upstreams: []model.Upstream{{URL: up}}, Policy: &model.HTTPPolicy{Cache: &cfg}})
	}
	s.Routes = append(s.Routes, model.PathRoute{Path: "/inherit", Exact: true, Upstreams: []model.Upstream{{URL: up}}, Policy: &model.HTTPPolicy{}})
	load(t, m, s)
	get := func(path, want string, headers ...string) string {
		t.Helper()
		h, b := fetchPath(t, s, "GET", path, 200, headers...)
		if h.Get("X-MoGate-Cache") != want {
			t.Fatalf("%s want %q got %v", path, want, h)
		}
		return b
	}
	for _, path := range []string{"/no-policy", "/cookie", "/private", "/variant"} {
		if get(path, "MISS") == get(path, "MISS") {
			t.Fatal(path)
		}
	}
	for _, path := range []string{"/public", "/fixed", "/inherit", "/smart"} {
		if get(path, "MISS") != get(path, "HIT") {
			t.Fatal(path)
		}
	}
	get("/public?a=1", "MISS")
	get("/public", "MISS", "Accept-Language", "zh")
	get("/public", "BYPASS", "Cookie", "id=some")
	get("/public", "BYPASS", "Authorization", "Bearer test")
	get("/public", "BYPASS", "Cache-Control", "max-age = 0")
	get("/public", "BYPASS", "Cache-Control", "min-fresh=1000")
	get("/off", "")
	get("/off", "")
	m.SiteCache(s.ID, true)
	get("/public", "MISS")
}

func TestSmartCacheExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newResponseCache(model.ProxyCache{SmartTTL: 5, Stale: 3})
		for _, cc := range []string{"max-age=60", "s-maxage=60"} {
			l := c.lookup(t.Context(), cc)
			resp := &http.Response{StatusCode: 200, ContentLength: 3, Header: http.Header{"Cache-Control": {cc}, "Age": {"2"}}, Body: io.NopCloser(strings.NewReader("one"))}
			c.capture(resp, cc, &l)
			if _, err := io.Copy(io.Discard, resp.Body); err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			time.Sleep(4 * time.Second)
			hit := c.lookup(t.Context(), cc).fresh
			if hit == nil || hit.response(nil).Header.Get("Age") != "6" {
				t.Fatal("missing or incorrect age", cc)
			}
			time.Sleep(time.Second)
			expired := c.lookup(t.Context(), cc)
			if expired.fresh != nil || (expired.stale != nil) != (cc == "max-age=60") {
				t.Fatal("unexpected stale eligibility", cc)
			}
			expired.release()
			time.Sleep(3 * time.Second)
			gone := c.lookup(t.Context(), cc)
			if gone.stale != nil || gone.fresh != nil {
				t.Fatal("served beyond stale window", cc)
			}
			gone.release()
		}
	})
}

func TestSmartCacheFills(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newResponseCache(model.ProxyCache{SmartTTL: 60})
		ctx := t.Context()
		lead := c.lookup(ctx, "same")
		makeBody := func(cc string) *http.Response {
			return &http.Response{StatusCode: 200, ContentLength: 3, Header: http.Header{"Cache-Control": {cc}}, Body: io.NopCloser(strings.NewReader("one"))}
		}
		resp := makeBody("max-age=10")
		c.capture(resp, "same", &lead)
		lead.release()
		wait := make(chan cacheLookup, 4)
		for range 4 {
			go func() { wait <- c.lookup(ctx, "same") }()
		}
		synctest.Wait()
		if len(wait) != 0 {
			t.Fatal("returned before cache commit")
		}
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		for range 4 {
			if r := <-wait; r.fresh == nil || string(r.fresh.body) != "one" {
				t.Fatal("missed concurrent fill")
			}
		}
		if c.stats.Hits != 4 || c.stats.Misses != 1 {
			t.Fatal(c.stats)
		}
		for _, tc := range []string{"private", "aborted", "canceled", "timeout", "purge"} {
			lead = c.lookup(ctx, tc)
			child, cancel := context.WithCancel(ctx)
			go func() { wait <- c.lookup(child, tc) }()
			synctest.Wait()
			resp = makeBody("max-age=10")
			switch tc {
			case "private":
				c.capture(makeBody("private"), tc, &lead)
				lead.release()
			case "aborted":
				c.capture(resp, tc, &lead)
				resp.Body.Close()
			case "canceled":
				cancel()
			case "timeout":
				time.Sleep(2 * time.Second)
			case "purge":
				c.mu.Lock()
				c.clearLocked()
				c.mu.Unlock()
				c.capture(resp, tc, &lead)
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
			synctest.Wait()
			select {
			case r := <-wait:
				if r.fresh != nil || r.stale != nil {
					t.Fatal(tc)
				}
				r.release()
			default:
				t.Fatal("waiter blocked", tc)
			}
			cancel()
			lead.release()
			if len(c.fills) != 0 || c.items[tc] != nil {
				t.Fatal(tc)
			}
		}
	})
}
