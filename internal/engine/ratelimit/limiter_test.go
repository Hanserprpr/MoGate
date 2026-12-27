package ratelimit

import (
	"hash/maphash"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestSlidingWindowBoundaryAndBan(t *testing.T) {
	s := shard{entries: map[uint64]*window{}}
	r := model.CCRule{WindowSeconds: 10, MaxRequests: 2}
	const sec = int64(time.Second)
	// A fixed-window implementation would incorrectly allow two at t=10s.
	for _, step := range []struct {
		at    int64
		allow bool
	}{
		{0, true}, {9 * sec, true}, {10*sec - 1, false}, {10 * sec, true}, {10*sec + 1, false}, {19 * sec, true}, {20 * sec, true},
	} {
		if got := s.allow(1, r, step.at); got != step.allow {
			t.Errorf("t=%d: got %v", step.at, got)
		}
	}
	r.BanSeconds = 3
	for _, step := range []struct {
		at    int64
		allow bool
	}{{0, true}, {1, true}, {2, false}, {3*sec + 1, false}, {3*sec + 2, true}} {
		if got := s.allow(2, r, step.at); got != step.allow {
			t.Errorf("ban t=%d: got %v", step.at, got)
		}
	}
}

func TestIsolationGlobAndCleanup(t *testing.T) {
	l := New()
	defer l.Close()
	r := model.CCRule{Enabled: true, ID: "a", PathPattern: "/api/*", MaxRequests: 1, WindowSeconds: 60, Action: "block"}
	d, err := Compile(l, []model.CCRule{r})
	if err != nil {
		t.Fatal(err)
	}
	check := func(site, path, ip string, blocked bool) {
		req := httptest.NewRequest("GET", path, nil)
		v := d.Detect(model.Site{ID: site, Engines: model.Engines{CC: true}}, req, ip, nil)
		if (v.Action == "block") != blocked {
			t.Errorf("%s %s %s: got %+v", site, path, ip, v)
		}
	}
	check("a", "/api/a/1", "ip", false)
	check("a", "/api/a/1?q=2", "ip", true)
	check("b", "/api/a/1", "ip", false)
	check("a", "/api/a/2", "ip", false)
	check("a", "/api/a/1", "ip2", false)
	for range 3 {
		check("a", "/api2", "ip", false)
	}
	l.sweep(int64(2 * time.Minute))
	check("a", "/api/a/1", "ip", false)
}

func TestShardedConcurrencyAndBounds(t *testing.T) {
	l := New()
	defer l.Close()
	r := model.CCRule{WindowSeconds: 60, MaxRequests: 50}
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for range 300 {
		wg.Go(func() {
			if l.Allow(r, "site", "/", "ip") {
				allowed.Add(1)
			}
		})
	}
	wg.Wait()
	if allowed.Load() != 50 {
		t.Fatalf("allowed %d", allowed.Load())
	}
	s := shard{entries: make(map[uint64]*window)}
	r.MaxRequests = slotsPerShard
	for i := 0; i < keysPerShard*2; i++ {
		s.allow(uint64(i), r, 0)
	}
	if len(s.entries) != keysPerShard {
		t.Fatal("wrong key count")
	}
	for range slotsPerShard {
		s.allow(100000, r, 0)
	}
	if s.slots > slotsPerShard || s.allow(100000, r, 0) {
		t.Fatal("slot limit")
	}
}

func TestPathFloodPreservesBanAndHotWindow(t *testing.T) {
	s := shard{entries: make(map[uint64]*window)}
	r := model.CCRule{WindowSeconds: 60, MaxRequests: 3, BanSeconds: 30}
	seed := maphash.MakeSeed()
	banned, hot := maphash.String(seed, "/login"), maphash.String(seed, "/checkout")
	for range r.MaxRequests {
		if !s.allow(banned, r, 0) || !s.allow(hot, r, 0) {
			t.Fatal("failed to fill initial windows")
		}
	}
	if s.allow(banned, r, 0) {
		t.Fatal("expected a ban")
	}
	// Route all path hashes directly to one shard. Both original entries
	// expire earlier than any of the new single-hit entries.
	const now = int64(time.Second)
	for i := range 5000 {
		key := maphash.String(seed, "/api/r"+strconv.Itoa(i))
		if !s.allow(key, r, now) {
			t.Fatalf("new path rejected at %d", i)
		}
	}
	if len(s.entries) != keysPerShard || s.slots != keysPerShard-2+r.MaxRequests {
		t.Fatalf("unexpected shard usage: %d entries, %d slots", len(s.entries), s.slots)
	}
	if w := s.entries[banned]; w == nil || w.bannedUntil <= now || s.allow(banned, r, now) {
		t.Fatal("active ban lost during path flood")
	}
	if w := s.entries[hot]; w == nil || w.size != r.MaxRequests || s.allow(hot, r, now) {
		t.Fatal("hot window lost during path flood")
	}
}

func TestEvictionOrder(t *testing.T) {
	const now = 10
	s := shard{entries: map[uint64]*window{
		0: {expires: 1}, // current key is never a candidate
		1: {expires: now, size: 8},
		2: {expires: 40, size: 1},
		3: {expires: 50, size: 1, bannedUntil: now},
		4: {expires: 25, size: 2},
		5: {expires: 30, size: 2},
		6: {expires: 20, size: 3},
		7: {expires: 11, bannedUntil: 11},
		8: {expires: 12, bannedUntil: 12},
	}}
	for key := uint64(1); key <= 8; key++ {
		s.evict(0, now)
		if s.entries[key] != nil || s.entries[0] == nil {
			t.Fatalf("expected eviction of key %d, remaining: %v", key, s.entries)
		}
	}
}

func TestRejectInvalidRule(t *testing.T) {
	ok := model.CCRule{MaxRequests: 5, WindowSeconds: 1, PathPattern: "/*", Action: "block"}
	if err := Validate(ok); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*model.CCRule){
		func(r *model.CCRule) { r.BanSeconds = -1 }, func(r *model.CCRule) { r.WindowSeconds = 0 }, func(r *model.CCRule) { r.MaxRequests = 0 }, func(r *model.CCRule) { r.Action = "invalid" }, func(r *model.CCRule) { r.PathPattern = "" },
	} {
		r := ok
		change(&r)
		if Validate(r) == nil {
			t.Errorf("accepted %+v", r)
		}
	}
}
