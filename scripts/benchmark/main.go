// Command benchmark runs a local-only end-to-end benchmark of bin/mogate.
// Run from the repository root. It never accepts a target URL or data directory.
package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"mogate/internal/model"
	"mogate/internal/storage"
)

const ccLimit = 10
const binary = "./bin/mogate"
const reportPath = "docs/BENCHMARK_REPORT.md"
const okBody = "mogate-benchmark-origin\n"

type instance struct {
	ctx    context.Context
	client http.Client
	base   string
	pid    int
}

type result struct {
	code                    int
	body, rule, engine, dlp string
	err                     error
}

func (r result) blocked() bool { return r.err == nil && (r.code == 403 || r.code == 429) }
func (r result) passed() bool  { return r.err == nil && r.code == 200 && r.body == okBody }
func (r result) String() string {
	if r.err != nil {
		return fmt.Sprintf("HTTP %d / %v", r.code, r.err)
	}
	if r.rule != "" {
		return fmt.Sprintf("%d (%s/%s)", r.code, r.engine, r.rule)
	}
	if r.dlp != "" {
		return fmt.Sprintf("%d (%s)", r.code, r.dlp)
	}
	return strconv.Itoa(r.code)
}

func (w *instance) send(site string, s sample) result {
	req, err := http.NewRequestWithContext(w.ctx, s.method, w.base+s.path, strings.NewReader(s.body))
	if err != nil {
		return result{err: err}
	}
	req.Host = site + ".test"
	req.Header.Set("Accept", "*/*")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 Version/17.6 Safari/605.1.15")
	if s.contentType != "" {
		req.Header.Set("Content-Type", s.contentType)
	}
	if s.header != "" {
		req.Header.Set(s.header, s.value)
	}
	resp, err := w.client.Do(req)
	if err != nil {
		return result{err: err}
	}
	defer resp.Body.Close()
	r := result{code: resp.StatusCode, rule: resp.Header.Get("X-MoGate-Rule-ID"), engine: resp.Header.Get("X-MoGate-Engine"), dlp: resp.Header.Get("X-MoGate-DLP")}
	if r.code == 200 || r.dlp != "" {
		var b []byte
		b, r.err = io.ReadAll(resp.Body)
		r.body = string(b)
	} else {
		_, r.err = io.Copy(io.Discard, resp.Body)
	}
	return r
}

func origin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	for i, l := range leaks {
		if r.URL.Path == "/fixture/"+strconv.Itoa(i) {
			io.WriteString(w, l.raw)
			return
		}
	}
	io.WriteString(w, okBody)
}

func loopback() (net.Listener, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	if p := ln.Addr().(*net.TCPAddr).Port; p == 8080 || p == 9443 {
		ln.Close()
		return nil, errors.New("OS allocated reserved port")
	}
	return ln, nil
}

// Seed before the WAF starts so the demo listener is never opened. Site IDs
// also partition aggregation keys and SQL measurements across workloads.
func seed(dir, upstream string, port int, perf bool, password string) (err error) {
	// Isolate the disposable benchmark DB from any operator-supplied credentials.
	st, err := storage.OpenWithOptions(dir, storage.InitOptions{AdminPassword: password})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, st.Close()) }()
	base, err := st.Site("site-1")
	if err != nil {
		return err
	}
	base.ListenPort, base.Upstream, base.Upstreams = port, upstream, nil
	ids := []string{"site-1", "mixed"}
	if !perf {
		ids = []string{"site-1", "pl2", "strict", "mask", "block", "wordpress", "rich-text", "flood", "business"}
	}
	for _, id := range ids {
		site := base
		site.ID, site.Name, site.Domains = id, id, []string{id + ".test"}
		switch id {
		case "pl2":
			site.CRSOverride.Enabled = true
			site.CRSOverride.ParanoiaLevel = 2
		case "mask", "block":
			site.DLP.Enabled = true
			site.DLP.Action = id
		}
		if err = st.SaveSite(site); err != nil {
			return err
		}
	}
	if perf {
		return nil
	}
	presets, err := st.Presets()
	if err != nil {
		return err
	}
	for _, p := range presets {
		switch p.ID {
		case "wordpress":
			p.SiteID = "wordpress"
		case "rich_text_editor":
			p.SiteID = "rich-text"
		default:
			continue
		}
		p.Enabled = true
		if err = st.SavePreset(p); err != nil {
			return err
		}
	}
	if err = st.SaveSchema(model.APISchema{SiteID: "strict", Enabled: true, StrictMode: true, Action: "block", RawSpec: `{"openapi":"3.0.3","info":{"title":"Books","version":"1"},"paths":{"/api/books/{id}":{"get":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}],"responses":{"200":{"description":"OK"}}}}}}`}); err != nil {
		return err
	}
	for _, id := range []string{"flood", "business"} {
		rule := model.CCRule{SiteID: id, ID: id, Name: id, Enabled: true, Action: "block", PathPattern: "/orders", WindowSeconds: 1, MaxRequests: ccLimit, KeyType: "ip"}
		if id == "business" {
			rule.KeyType, rule.KeyName = "header", "X-Account"
		}
		if err = st.SaveCCRule(rule); err != nil {
			return err
		}
	}
	return nil
}

type aggregate struct{ rows, hits int }

func (a aggregate) ratio() string {
	if a.rows == 0 {
		return "—"
	}
	return fmt.Sprintf("%.2f×", float64(a.hits)/float64(a.rows))
}

func (b *benchmark) readDB(dir string, perf bool) error {
	dsn := url.URL{Scheme: "file", Path: filepath.Join(dir, "mogate.db"), RawQuery: "mode=ro"}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return err
	}
	defer db.Close()
	if perf {
		var level, enabled, groups, all int
		if err = db.QueryRow(`SELECT json_extract(data,'$.paranoia_level'),json_extract(data,'$.enabled') FROM engine_configs WHERE id='coraza'`).Scan(&level, &enabled); err != nil {
			return err
		}
		if err = db.QueryRow(`SELECT count(*),sum(json_extract(data,'$.enabled')) FROM coraza_groups`).Scan(&all, &groups); err != nil {
			return err
		}
		if level != 1 || enabled != 1 || groups != all || groups == 0 {
			return errors.New("expected full PL1")
		}
		if err = db.QueryRow(`SELECT count(*),sum(json_extract(data,'$.enabled')) FROM virtual_patches WHERE json_extract(data,'$.builtin')=1`).Scan(&all, &b.patches); err != nil {
			return err
		}
		if b.patches != all || all == 0 {
			return errors.New("expected enabled builtins")
		}
		if err = db.QueryRow(`SELECT json_extract(data,'$.event_aggregate_window_sec') FROM system_settings WHERE id='settings'`).Scan(&b.window); err != nil {
			return err
		}
	}
	for _, id := range []string{"mixed", "flood", "business"} {
		if (id == "mixed") != perf {
			continue
		}
		var a aggregate
		if err = db.QueryRow(`SELECT count(*),coalesce(sum(repeat_count),0) FROM attack_events WHERE site_id=? AND action='blocked'`, id).Scan(&a.rows, &a.hits); err != nil {
			return err
		}
		b.db[id] = a
		verify := func(blocks int) {
			if blocks != a.hits {
				b.issue("%s HTTP 拦截 %d 次，SQLite 合计 %d 次，需检查事件持久化", id, blocks, a.hits)
			}
		}
		for _, t := range b.bursts {
			if t.site == id {
				verify(t.blocked)
			}
		}
		for _, l := range b.loads {
			if l.site == id {
				verify(l.blocked)
			}
		}
	}
	return nil
}

type benchmark struct {
	env                            environment
	rules, ranges, patches, window int
	idle, settled                  float64
	loads                          []load
	db                             map[string]aggregate
	checks                         []check
	bursts                         []burst
	issues                         []string
}

func (b *benchmark) issue(format string, args ...any) {
	b.issues = append(b.issues, fmt.Sprintf(format, args...))
}

var metadata = regexp.MustCompile(`Proxy loopback only \| GOMAXPROCS=2 CRS=([0-9]+) GeoIP=([0-9]+)`)

func (b *benchmark) phase(ctx context.Context, upstream string, perf bool) (err error) {
	dir, err := os.MkdirTemp("", "mogate-bench-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	ln, err := loopback()
	if err != nil {
		return err
	}
	defer ln.Close()
	addr := ln.Addr().String()
	password := rand.Text()
	if err = seed(dir, upstream, ln.Addr().(*net.TCPAddr).Port, perf, password); err != nil {
		return err
	}
	path, err := filepath.Abs(binary)
	if err != nil {
		return err
	}
	logPath := filepath.Join(dir, "waf.log")
	log, err := os.Create(logPath)
	if err != nil {
		return err
	}
	defer log.Close()
	cmd := exec.Command(path, "-data-dir", dir, "-admin-addr", "127.0.0.1:0", "-proxy-loopback")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOMAXPROCS=2", "GOMEMLIMIT=4GiB")
	cmd.Stdout, cmd.Stderr = log, log
	if err = ln.Close(); err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	var exit error
	go func() { exit = cmd.Wait(); close(done) }()
	w := &instance{ctx: ctx, base: "http://" + addr, pid: cmd.Process.Pid, client: http.Client{
		Timeout: 3 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: workers, DisableCompression: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	defer func() {
		w.client.CloseIdleConnections()
		select {
		case <-done:
			err = errors.Join(err, errors.New("WAF exited unexpectedly"))
		default:
			_ = cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-done:
			case <-time.After(12 * time.Second):
				_ = cmd.Process.Kill()
				<-done
				err = errors.Join(err, errors.New("shutdown timed out"))
			}
		}
		logs, readErr := os.ReadFile(logPath)
		err = errors.Join(err, exit, readErr)
		for line := range strings.SplitSeq(string(logs), "\n") {
			if strings.Contains(line, "panic") || strings.Contains(line, "Dropped ") || strings.Contains(line, "storage background write") || strings.Contains(line, "DATA RACE") {
				b.issue("进程日志 %s", line)
			}
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, string(logs))
			return
		}
		err = b.readDB(dir, perf)
	}()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.After(30 * time.Second)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-done:
			return errors.New("startup failed; rebuild with -tags embed_ui")
		case <-deadline:
			return errors.New("WAF readiness timeout")
		case <-ticker.C:
			logs, e := os.ReadFile(logPath)
			if e != nil {
				return e
			}
			match := metadata.FindSubmatch(logs)
			if match == nil || !strings.Contains(string(logs), "Active proxy ports [") {
				continue
			}
			b.rules, _ = strconv.Atoi(string(match[1]))
			b.ranges, _ = strconv.Atoi(string(match[2]))
			if b.rules == 0 || b.ranges == 0 {
				return errors.New("missing rule or range count")
			}
			if perf {
				if e = pause(ctx, time.Second); e != nil {
					return e
				}
				b.idle, e = rss(w.pid)
				if e != nil {
					return e
				}
			}
			if r := w.send("site-1", get("/ready")); !r.passed() {
				return fmt.Errorf("unexpected readiness response %s", r)
			}
			if perf {
				return b.performance(w)
			}
			b.env.readEngineVersions(w, logs, password)
			if err := b.security(w); err != nil {
				return err
			}
			return b.additionalChecks(w)
		}
	}
}

// Only query the disposable control plane, outside the performance phase.
var controlPlane = regexp.MustCompile(`MoGate control plane (http://127\.0\.0\.1:[0-9]+)\s`)

func (e *environment) readEngineVersions(w *instance, logs []byte, password string) {
	match := controlPlane.FindSubmatch(logs)
	if match == nil {
		return
	}
	call := func(method, path, body, token string, dst any) bool {
		req, err := http.NewRequestWithContext(w.ctx, method, string(match[1])+"/api/v1/"+path, strings.NewReader(body))
		if err != nil {
			return false
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		} else {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := w.client.Do(req)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		return resp.StatusCode == http.StatusOK && json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(dst) == nil
	}
	var login struct{ Data struct{ Token string } }
	var engines struct {
		Data struct{ Coraza, Semantic struct{ Version string } }
	}
	credentials, _ := json.Marshal(map[string]string{"username": "admin", "password": password})
	if !call("POST", "auth/login", string(credentials), "", &login) || login.Data.Token == "" ||
		!call("GET", "engines", "", login.Data.Token, &engines) {
		return
	}
	e.semantic = strings.TrimPrefix(engines.Data.Semantic.Version, "v")
	// Older control planes may omit the combined version. Keep buildinfo then.
	if v, ok := strings.CutPrefix(engines.Data.Coraza.Version, "Coraza "); ok {
		if engine, rules, ok := strings.Cut(v, " + OWASP CRS "); ok && engine != "" && rules != "" {
			e.coraza, e.crs = engine, rules
		}
	}
}

// security owns the original matrix, boundary cases and policy measurements.
func (b *benchmark) additionalChecks(w *instance) error {
	groups := []group{{evasionGroup, evasions()}, {conventionalGroup, conventionalBenign()}}
	for _, site := range []string{"site-1", "pl2"} {
		for _, g := range groups {
			for _, s := range g.cases {
				if err := w.ctx.Err(); err != nil {
					return err
				}
				r := w.send(site, s)
				ok := r.passed()
				if g.name == evasionGroup {
					ok = r.blocked()
				}
				b.checks = append(b.checks, check{site, g.name, s, r, ok})
				if !ok && (g.name == evasionGroup || !r.blocked()) {
					b.issue("%s / %s 未达预期 %s，%s", level(site), g.name, r, s.describe())
				}
			}
		}
	}
	return w.ctx.Err()
}

func pause(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

func run(ctx context.Context) error {
	b := benchmark{db: make(map[string]aggregate)}
	var err error
	if b.env, err = inspect(); err != nil {
		return err
	}
	ln, err := loopback()
	if err != nil {
		return err
	}
	server := &http.Server{Handler: http.HandlerFunc(origin), ReadHeaderTimeout: 3 * time.Second}
	defer server.Close()
	go server.Serve(ln)
	for _, perf := range []bool{false, true} {
		if err = b.phase(ctx, "http://"+ln.Addr().String(), perf); err != nil {
			if ctx.Err() == nil && (len(b.checks) > 0 || len(b.issues) > 0) {
				b.issue("运行中断，结果不完整。%v", err)
				if e := b.write(); e != nil {
					return errors.Join(err, e)
				}
			}
			return err
		}
	}
	return b.write()
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx)
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(reportPath)
}
