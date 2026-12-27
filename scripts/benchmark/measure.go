package main

import (
	"fmt"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	workers  = 32
	duration = 10 * time.Second
	interval = 100 * time.Millisecond
)

type check struct {
	site, group string
	s           sample
	r           result
	ok          bool
}

func (b *benchmark) security(w *instance) error {
	fmt.Println("Running isolated policy checks")
	record := func(site, group string, s sample, r result, ok bool) {
		b.checks = append(b.checks, check{site, group, s, r, ok})
		if r.err != nil || r.code >= 500 {
			b.issue("%s / %s 发生异常 %s，%s", site, group, r, s.describe())
		}
	}
	for _, site := range []string{"site-1", "pl2"} {
		for _, g := range attacks() {
			for i, s := range g.cases {
				if err := w.ctx.Err(); err != nil {
					return err
				}
				r := w.send(site, s)
				record(site, g.name, s, r, r.blocked())
				if g.name == "CVE 与敏感文件补丁" {
					want := []string{"710001", "710001", "710001", "710002", "710003", "710004", "710004", "710004", "710004", "710005"}[i]
					if !r.blocked() || r.rule != want {
						b.issue("虚拟补丁归因异常 %s %s，预期 %s，实际 %s", site, s.describe(), want, r)
					}
				}
			}
		}
		for _, s := range benign() {
			r := w.send(site, s)
			record(site, "正常业务", s, r, r.passed())
		}
	}
	for _, e := range editors {
		site := "wordpress"
		if e.preset == "rich_text_editor" {
			site = "rich-text"
		}
		r := w.send(site, e.request)
		record(site, e.preset, e.request, r, r.passed())
	}
	for _, s := range strictCases {
		r := w.send("strict", s)
		record("strict", "OpenAPI", s, r, r.blocked() && r.rule == "shadow-api")
	}
	control := get("/api/books/42")
	r := w.send("strict", control)
	record("strict", "已声明路径", control, r, r.passed())
	for i, l := range leaks {
		s := get("/fixture/" + strconv.Itoa(i))
		for _, mode := range []string{"mask", "block"} {
			r := w.send(mode, s)
			ok := r.err == nil && r.code == 200 && r.dlp == "masked" && r.body == l.masked
			if mode == "block" {
				ok = r.blocked() && r.code == 403 && r.dlp == "blocked" && strings.Contains(r.body, "响应已被拦截")
				for line := range strings.SplitSeq(l.raw, "\n") {
					ok = ok && !strings.Contains(r.body, line)
				}
			}
			record(mode, l.kind, s, r, ok)
			if !ok {
				b.issue("DLP %s %s 校验失败，HTTP %s", mode, l.kind, r)
			}
		}
	}
	for _, id := range []string{"flood", "business"} {
		s := get("/orders?id=1%20OR%202%3D2")
		if id == "business" {
			s = get("/orders").with("X-Account", "alice")
		}
		var responses [200]result
		var wg sync.WaitGroup
		start := time.Now()
		for worker := range workers {
			wg.Go(func() {
				for i := worker; i < len(responses); i += workers {
					responses[i] = w.send(id, s)
				}
			})
		}
		wg.Wait()
		t := burst{site: id, elapsed: time.Since(start), n: len(responses)}
		if id == "business" {
			t.control = w.send(id, s.with("X-Account", "bob"))
		}
		for _, v := range responses {
			switch {
			case v.blocked():
				t.blocked++
				if v.engine == "cc" && v.rule == id {
					t.cc++
				}
			case v.passed():
				t.passed++
			default:
				t.errors++
				t.last = v
			}
		}
		if t.elapsed > time.Second || t.errors > 0 || t.cc != t.n-ccLimit || id == "business" && (!t.control.passed() || t.passed != ccLimit) || id == "flood" && t.blocked != t.n {
			b.issue("%s 突发未达预期，异常数 %d，最后异常 %s", id, t.errors, t.last)
		}
		b.bursts = append(b.bursts, t)
	}
	return w.ctx.Err()
}

type burst struct {
	site                           string
	n, blocked, passed, cc, errors int
	elapsed                        time.Duration
	control, last                  result
}

func rss(pid int) (float64, error) {
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0, fmt.Errorf("ps RSS pid %d: %w", pid, err)
	}
	kib, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || kib <= 0 {
		return 0, fmt.Errorf("invalid RSS %q", out)
	}
	return float64(kib) / 1024, nil
}

type load struct {
	finished                                            time.Time
	site                                                string
	n, positive, blocked, errors, serverErrors, samples int
	firstError                                          string
	peak                                                float64
	elapsed                                             time.Duration
	latency                                             []time.Duration
}

func (l load) qps() float64 { return float64(l.n) / l.elapsed.Seconds() }

// Nearest rank, including errors and the time to drain the response body.
func (l load) percentile(p int) float64 {
	return float64(l.latency[(p*l.n+99)/100-1]) / float64(time.Millisecond)
}

var negative = get("/api/books?page=1&sort=title")
var positive = []sample{search("1 OR 2=2"), search("<script>alert(1)</script>"), get("/.env")}

func traffic(i uint64, mixed bool) (sample, bool) {
	if mixed && i%5 == 4 {
		return positive[i/5%uint64(len(positive))], true
	}
	return negative, false
}

func measure(w *instance, site string) (load, error) {
	l := load{site: site}
	var count atomic.Uint64
	var wg sync.WaitGroup
	var partial [workers]load
	ready := make(chan struct{})
	var start, end time.Time
	for i := range workers {
		wg.Go(func() {
			local := &partial[i]
			<-ready
			for w.ctx.Err() == nil && time.Now().Before(end) {
				s, attack := traffic(count.Add(1)-1, site == "mixed")
				t := time.Now()
				r := w.send(site, s)
				local.latency = append(local.latency, time.Since(t))
				if attack {
					local.positive++
				}
				if r.blocked() {
					local.blocked++
				}
				if r.code >= 500 {
					local.serverErrors++
				}
				if attack && !r.blocked() || !attack && !r.passed() {
					local.errors++
					if local.firstError == "" {
						local.firstError = fmt.Sprintf("%s → %s", s.describe(), r)
					}
				}
			}
		})
	}
	done := make(chan time.Time, 1)
	go func() { wg.Wait(); done <- time.Now() }()
	tick := time.NewTicker(interval)
	defer tick.Stop()
	start = time.Now()
	end = start.Add(duration)
	close(ready)
	var sampleErr error
	for {
		select {
		case <-tick.C:
			if sampleErr != nil {
				continue
			}
			v, err := rss(w.pid)
			if err != nil {
				sampleErr = err
				continue
			}
			l.peak = max(l.peak, v)
			l.samples++
		case finished := <-done:
			l.finished = finished
			l.elapsed = finished.Sub(start)
			if err := w.ctx.Err(); err != nil {
				return l, err
			}
			if sampleErr != nil {
				return l, sampleErr
			}
			for _, v := range partial {
				l.positive += v.positive
				l.blocked += v.blocked
				l.errors += v.errors
				l.serverErrors += v.serverErrors
				l.latency = append(l.latency, v.latency...)
				if l.firstError == "" {
					l.firstError = v.firstError
				}
			}
			l.n = len(l.latency)
			if l.n == 0 || l.samples == 0 {
				return l, fmt.Errorf("no samples for %s", site)
			}
			return l, nil
		}
	}
}

func (b *benchmark) performance(w *instance) error {
	var settledAt time.Time
	for _, site := range []string{"site-1", "mixed"} {
		fmt.Printf("Measuring %s (%d workers, %s)\n", site, workers, duration)
		l, err := measure(w, site)
		if err != nil {
			return err
		}
		if l.errors > 0 {
			b.issue("%s 出现 %d 次预期外结果，其中 5xx 共 %d 次。示例 %s", site, l.errors, l.serverErrors, l.firstError)
		}
		settledAt = l.finished.Add(2 * time.Second)
		b.loads = append(b.loads, l)
	}
	if err := pause(w.ctx, time.Until(settledAt)); err != nil {
		return err
	}
	var err error
	b.settled, err = rss(w.pid)
	for _, l := range b.loads {
		slices.Sort(l.latency)
	}
	return err
}
