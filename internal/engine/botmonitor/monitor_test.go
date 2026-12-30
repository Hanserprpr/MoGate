package botmonitor

import (
	"encoding/json"
	"fmt"
	"mogate/internal/model"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func site(id string) model.Site {
	return model.Site{ID: id, Enabled: true, Mode: "protect", BotMonitor: model.BotMonitorConfig{
		Mode: "observe", Prefixes: []string{"/", "/library/", "/library/v2/"}, ExcludePaths: []string{"/library/keep/"},
		KeyType: "cookie", KeyName: "sid", Requests: 4, Resources: 3, Sequence: 4, Concurrent: 3,
	}.Normalized()}
}

func TestIsolationAndRedaction(t *testing.T) {
	var tr Tracker
	p := Compile(site("one"))
	read := func(p *Policy, path, id string) *model.AttackEvent {
		req := httptest.NewRequest("GET", "https://example.test"+path+"?secret=do-not-log", nil)
		req.Header.Set("Cookie", "sid="+id)
		req.Header.Set("Authorization", "Bearer do-not-log")
		req.Header.Set("RSC", "1")
		sample := tr.Begin(p, req, "192.0.2.1")
		defer sample.End()
		return sample.Event
	}
	const id = "private-session"
	for _, u := range []string{"/library/1", "/library/v2/1", "/library/v2/2", "/library/keep/1", "/library/keep/2", "/library/keep/3", "/library/2"} {
		if e := read(p, u, id); e != nil {
			t.Fatal(e)
		}
	}
	if read(Compile(site("two")), "/library/3", id) != nil || read(p, "/library/3", "other") != nil {
		t.Fatal("mixed scopes")
	}
	e := read(p, "/library/3", id)
	if e == nil || e.MLScore != 0.35 || e.URI != "/library/*" || !strings.Contains(e.RuleMsg, "RSC") {
		t.Fatal(e)
	}
	e = read(Compile(site("one")), "/library/4", id)
	if e == nil || e.MLScore != 1 || e.Action != "observed" || !strings.Contains(e.RuleMsg, "连续遍历") {
		t.Fatal(e)
	}
	data, _ := json.Marshal(e)
	for _, s := range []string{id, "do-not-log", "/library/4", "Bearer"} {
		if strings.Contains(string(data), s) {
			t.Fatal("leak", string(data))
		}
	}
	if read(p, "/library/5", id) != nil {
		t.Fatal("repeated event in same tier")
	}
}

func TestSafeTrafficAndQueryResources(t *testing.T) {
	var tr Tracker
	s := site("only")
	s.BotMonitor.ResourceParam = "item"
	s.BotMonitor.KeyType = "header"
	s.BotMonitor.KeyName = "X-Account"
	p := Compile(s)
	for _, tc := range [][3]string{
		{"POST", "/save", ""}, {"PUT", "/update", ""}, {"GET", "/__mogate_wr/heartbeat", ""}, {"GET", "/a.js", ""}, {"GET", "/page", "Next-Router-Prefetch"}, {"GET", "/data", "Sec-Purpose"}, {"GET", "/file", "Range"}, {"GET", "/foo", "Upgrade"},
	} {
		req := httptest.NewRequest(tc[0], tc[1], nil)
		if tc[2] != "" {
			req.Header.Set(tc[2], "prefetch")
		}
		if tr.Begin(p, req, "ip").actor != nil {
			t.Fatal(tc)
		}
	}
	for i := range 4 {
		r := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/read?item=%d", 20-i), nil)
		r.Header.Set("X-Account", "opaque")
		sample := tr.Begin(p, r, fmt.Sprint(i))
		sample.End()
		if i == 3 && (sample.Event == nil || sample.Event.MLScore != 1 || !strings.Contains(sample.Event.RuleMsg, "API")) {
			t.Fatal(sample.Event)
		}
	}
	for _, mode := range []string{"maintenance", "bypass"} {
		s.Mode = mode
		if Compile(s) != nil {
			t.Fatal(mode)
		}
	}
	s.Mode = "protect"
	s.BotMonitor.Mode = "off"
	if Compile(s) != nil {
		t.Fatal("off enabled")
	}
}

func TestTimingAndLimits(t *testing.T) {
	var w window
	cfg := model.BotMonitorConfig{}.Normalized()
	base := time.Unix(123, 0)
	for i := range 10 {
		w.add(cfg, resource{id: uint64(i), number: -1}, base.Add(time.Second*time.Duration(i)), 1)
	}
	if w.signals != periodic {
		t.Fatal(w.signals)
	}
	score, _ := w.add(cfg, resource{number: -1}, base.Add(time.Minute), 11)
	if score != 40 || w.requests != 1 || w.signals != parallel|sustained {
		t.Fatal(w)
	}
	for i := range 300 {
		w.add(cfg, resource{id: uint64(i), number: -1}, base.Add(5*time.Minute), 1)
	}
	if len(w.seen) != 128 || w.sustained {
		t.Fatal(len(w.seen))
	}
	var b bucket
	for i := range 1000 {
		b.get(uint64(i))
	}
	if len(b.entries) != perShard || b.lru.Len() != perShard {
		t.Fatal("LRU overflow")
	}
	var tr Tracker
	for i := range maxEventsPerSecond + 1 {
		if tr.allowEvent(base) != (i < maxEventsPerSecond) {
			t.Fatal(i)
		}
	}
	if !tr.allowEvent(base.Add(time.Second)) {
		t.Fatal("budget did not recover")
	}
}

func TestConcurrentReads(t *testing.T) {
	p := Compile(site("parallel"))
	var tr Tracker
	var wg sync.WaitGroup
	start := make(chan struct{})
	ready := make(chan Sample, 32)
	for range 32 {
		wg.Go(func() {
			sample := tr.Begin(p, httptest.NewRequest("GET", "/read", nil), "ip")
			ready <- sample
			<-start
			sample.End()
		})
	}
	var a *actor
	for range 32 {
		a = (<-ready).actor
	}
	close(start)
	wg.Wait()
	if a.active.Load() != 0 || a.peak != 32 || a.signals != volume|parallel {
		t.Fatal(a)
	}
}
