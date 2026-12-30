package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mogate/internal/engine/geoip"
	"mogate/internal/model"
)

type AccessEntry struct {
	DetailCursor   string `json:"detail_cursor,omitempty"`
	EventID        string `json:"event_id,omitempty"`
	Country        string `json:"country,omitempty"`
	path, originID string
	Time           time.Time `json:"time"`
	ID             string    `json:"id"`
	IP             string    `json:"ip"`
	Host           string    `json:"host"`
	Method         string    `json:"method"`
	URI            string    `json:"uri"`
	Protocol       string    `json:"protocol"`
	Status         int       `json:"status"`
	Received       int64     `json:"received"`
	Sent           int64     `json:"sent"`
	DurationMS     float64   `json:"duration_ms"`
	Origin         string    `json:"origin,omitempty"`
	OriginMS       float64   `json:"origin_ms,omitempty"`
	Attempts       int       `json:"attempts,omitempty"`
	Cache          string    `json:"cache,omitempty"`
	Blocked        bool      `json:"blocked,omitempty"`
	UserAgent      string    `json:"user_agent,omitempty"`
	Line           string    `json:"line,omitempty"`
}

type AccessPage struct {
	cursors     []string
	Windowed    bool          `json:"windowed,omitempty"`
	Next        string        `json:"next_cursor,omitempty"`
	Items       []AccessEntry `json:"items"`
	Dropped     uint64        `json:"dropped"`
	WriteErrors uint64        `json:"write_errors"`
	Limited     bool          `json:"limited"`
}

func (e AccessEntry) format(pattern string) string {
	var out strings.Builder
	start := 0
	for _, pos := range tokenPattern.FindAllStringIndex(pattern, -1) {
		out.WriteString(pattern[start:pos[0]])
		start = pos[1]
		var value string
		switch variableName(pattern[pos[0]:pos[1]]) {
		case "$":
			value = "$"
		case "time_iso8601":
			value = e.Time.Format(time.RFC3339Nano)
		case "request_id":
			value = e.ID
		case "remote_addr":
			value = e.IP
		case "host":
			value = e.Host
		case "request":
			value = e.Method + " " + e.URI + " " + e.Protocol
		case "request_method":
			value = e.Method
		case "uri":
			value = e.path
		case "upstream_http_x_request_id":
			value = e.originID
		case "request_uri":
			value = e.URI
		case "status":
			value = strconv.Itoa(e.Status)
		case "request_length":
			value = strconv.FormatInt(e.Received, 10)
		case "body_bytes_sent":
			value = strconv.FormatInt(e.Sent, 10)
		case "request_time":
			value = strconv.FormatFloat(e.DurationMS/1000, 'f', 3, 64)
		case "upstream_addr":
			value = e.Origin
		case "upstream_response_time":
			value = strconv.FormatFloat(e.OriginMS/1000, 'f', 3, 64)
		case "upstream_cache_status":
			value = e.Cache
		case "http_user_agent":
			value = e.UserAgent
		}
		if value == "" {
			value = "-"
		}
		quoted := strconv.Quote(value)
		out.WriteString(quoted[1 : len(quoted)-1])
		if out.Len() > 8192 {
			return clip(out.String(), 8192)
		}
	}
	out.WriteString(pattern[start:])
	return out.String()
}

type countedBody struct {
	io.ReadCloser
	n atomic.Int64
}

func (c *countedBody) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	c.n.Add(int64(n))
	return n, err
}

type logItem struct {
	dir       string
	cfg       model.AccessLogConfig
	entry     AccessEntry
	barrier   chan struct{}
	retention map[string]model.AccessLogConfig
}

// One writer per process. A full queue must never block the reverse proxy.
// Counters surface both backpressure and persistent storage failures.
type accessLog struct {
	mu                   sync.Mutex
	queue                chan logItem
	done                 chan struct{}
	closed               bool
	dropped, writeErrors atomic.Uint64
}

func accessDir(dataDir, id string) string {
	sum := sha256.Sum256([]byte(id))
	return filepath.Join(dataDir, "access", hex.EncodeToString(sum[:16]))
}

func (a *accessLog) record(target *route, s *requestState, code int, sent, received int64) {
	req := s.request
	id := s.vars.id
	if id == "" {
		id = model.NewID("req")
	}
	path := req.URL.Path
	if s.effective != nil {
		path = s.effective.Path
	}
	entry := AccessEntry{path: clip(path, 8192), originID: s.originID, Time: s.start.UTC(), ID: id, IP: s.ip, Host: req.Host, Method: clip(req.Method, 64), URI: safeURI(req.URL),
		Protocol: req.Proto, Status: code, Sent: sent, Received: received, DurationMS: float64(time.Since(s.start)) / 1e6,
		Origin: s.upstream, OriginMS: float64(s.upstreamTime) / 1e6, Attempts: s.attempts, Cache: s.cache,
		Blocked: s.blocked, UserAgent: strings.Clone(clip(req.UserAgent(), 512))}
	if id := s.eventID.Load(); id != nil {
		entry.EventID = *id
	}
	item := logItem{dir: accessDir(target.dataDir, target.site.ID), cfg: *target.site.Web.AccessLog, entry: entry}
	a.submit(item)
}

// A restart must enforce retention even on a site receiving no traffic.
func (a *accessLog) retain(dataDir string, sites []model.Site) {
	var targets map[string]model.AccessLogConfig
	for _, site := range sites {
		if site.Web == nil || site.Web.AccessLog == nil {
			continue
		}
		if targets == nil {
			targets = make(map[string]model.AccessLogConfig)
		}
		targets[accessDir(dataDir, site.ID)] = *site.Web.AccessLog
	}
	if len(targets) > 0 {
		a.submit(logItem{retention: targets})
	}
}

func (a *accessLog) submit(item logItem) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return
	}
	if a.queue == nil {
		a.queue = make(chan logItem, 4096)
		a.done = make(chan struct{})
		go a.write()
	}
	select {
	case a.queue <- item:
	default:
		a.dropped.Add(1)
	}
}

func (a *accessLog) shutdown(ctx context.Context) {
	a.mu.Lock()
	if !a.closed && a.queue != nil {
		close(a.queue)
	}
	a.closed = true
	done := a.done
	a.mu.Unlock()
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
		}
	}
}

type logFile struct {
	file *os.File
	size int64
	day  string
	cfg  model.AccessLogConfig
	last time.Time
}

const dayLayout = "2006-01-02"

var segmentName = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{19}\.jsonl$`)

func segments(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	var paths []string
	for _, entry := range entries {
		if entry.Type().IsRegular() && segmentName.MatchString(entry.Name()) {
			paths = append(paths, filepath.Join(dir, entry.Name()))
		}
	}
	slices.Reverse(paths)
	return paths, nil
}

func pruneLogs(dir string, cfg model.AccessLogConfig, now time.Time) error {
	files, err := segments(dir)
	if err != nil {
		return err
	}
	days, count := cfg.KeepDays, cfg.KeepFiles
	if days == 0 {
		days = 7
	}
	if count == 0 {
		count = 14
	}
	cutoff := now.AddDate(0, 0, 1-days).Format(dayLayout)
	for i, path := range files {
		if i >= count || filepath.Base(path)[:10] < cutoff {
			if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

// Reuse the last complete segment after an idle close or restart. Never
// append to a truncated line left behind by an interrupted process.
func openLogSegment(dir string, now time.Time, remaining int64) (*os.File, int64, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, 0, err
	}
	files, err := segments(dir)
	if err != nil {
		return nil, 0, err
	}
	day := now.Format(dayLayout)
	if len(files) > 0 && strings.HasPrefix(filepath.Base(files[0]), day+"-") {
		f, err := os.OpenFile(files[0], os.O_RDWR|os.O_APPEND, 0)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, 0, err
		}
		if err == nil {
			st, err := f.Stat()
			if err == nil && st.Mode().IsRegular() && st.Size() <= remaining {
				var buf [1]byte
				if st.Size() == 0 {
					return f, 0, nil
				}
				if _, err := f.ReadAt(buf[:], st.Size()-1); err == nil && buf[0] == '\n' {
					return f, st.Size(), nil
				}
			}
			f.Close()
		}
	}
	for i := int64(0); i < 10; i++ {
		name := fmt.Sprintf("%s-%019d.jsonl", day, now.UnixNano()+i)
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, 0600)
		if !errors.Is(err, fs.ErrExist) {
			return f, 0, err
		}
	}
	return nil, 0, fs.ErrExist
}

func (f *logFile) append(item logItem, now time.Time) error {
	e := item.entry
	if item.cfg.Format != "" {
		e.Line = e.format(item.cfg.Format)
		// Do not reintroduce client identifiers or query strings omitted by
		// an imported custom log format in the companion structured fields.
		if item.cfg.LimitClientFields {
			ip, agent, query := false, false, false
			for _, token := range tokenPattern.FindAllString(item.cfg.Format, -1) {
				switch variableName(token) {
				case "remote_addr":
					ip = true
				case "http_user_agent":
					agent = true
				case "request", "request_uri":
					query = true
				}
			}
			if !ip {
				e.IP = ""
			}
			if !agent {
				e.UserAgent = ""
			}
			if !query {
				e.URI, _, _ = strings.Cut(e.URI, "?")
			}
		}
	}
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	limit := item.cfg.RotateMB
	if limit == 0 {
		limit = 32
	}
	day := now.Format(dayLayout)
	f.last = now
	if f.file == nil || day != f.day || f.size+int64(len(data)) > int64(limit)<<20 || item.cfg != f.cfg {
		if f.file != nil {
			f.file.Close()
			f.file = nil
		}
		file, size, err := openLogSegment(item.dir, now, (int64(limit)<<20)-int64(len(data)))
		if err != nil {
			return err
		}
		f.file, f.day, f.size, f.cfg = file, day, size, item.cfg
		if err := pruneLogs(item.dir, f.cfg, now); err != nil {
			return err
		}
	}
	n, err := f.file.Write(data)
	f.size += int64(n)
	if err != nil {
		return err
	}
	if f.cfg.Stdout {
		if e.Line != "" {
			_, err = fmt.Fprintln(os.Stdout, e.Line)
		} else {
			_, err = os.Stdout.Write(data)
		}
	}
	return err
}

func (a *accessLog) write() {
	files := make(map[string]*logFile)
	ticker := time.NewTicker(time.Minute)
	defer func() {
		ticker.Stop()
		for _, file := range files {
			if file.file != nil {
				file.file.Close()
			}
		}
		close(a.done)
	}()
	for {
		select {
		case item, ok := <-a.queue:
			if !ok {
				return
			}
			if item.barrier != nil {
				close(item.barrier)
				continue
			}
			if item.retention != nil {
				now := time.Now().UTC()
				for dir, cfg := range item.retention {
					f := files[dir]
					if f != nil && f.cfg == cfg {
						continue
					}
					if f != nil && f.file != nil {
						f.file.Close()
					}
					files[dir] = &logFile{cfg: cfg, last: now, day: now.Format(dayLayout)}
					if err := pruneLogs(dir, cfg, now); err != nil {
						a.writeErrors.Add(1)
					}
				}
				continue
			}
			f := files[item.dir]
			if f == nil {
				f = new(logFile)
				files[item.dir] = f
			}
			if err := f.append(item, time.Now().UTC()); err != nil {
				if n := a.writeErrors.Add(1); n == 1 || n%1000 == 0 {
					log.Printf("access log write failed (%d): %v", n, err)
				}
			}
		case now := <-ticker.C:
			for dir, file := range files {
				if file.file != nil && now.Sub(file.last) > 5*time.Minute {
					file.file.Close()
					file.file = nil
				}
				if file.day != now.UTC().Format(dayLayout) {
					if err := pruneLogs(dir, file.cfg, now.UTC()); err != nil {
						a.writeErrors.Add(1)
					}
					if file.file == nil {
						file.day = now.UTC().Format(dayLayout)
					}
					if now.Sub(file.last) > 366*24*time.Hour {
						delete(files, dir)
					}
				}
			}
		}
	}
}

// Recent-window queries avoid unbounded scans of an active log. Older
// segments are available to local log collectors as newline-delimited JSON.
func (m *Manager) AccessLogs(ctx context.Context, dataDir, siteID, query string, status, limit int, window ...model.LogWindow) (AccessPage, error) {
	return m.readAccessLogs(ctx, dataDir, siteID, query, status, limit, false, window...)
}

// RemoteAccessLogs filters the redacted records, not the original query
// strings. A search must not reveal whether a hidden parameter was present.
func (m *Manager) RemoteAccessLogs(ctx context.Context, dataDir, siteID, query string, status, limit int, window ...model.LogWindow) (AccessPage, error) {
	return m.readAccessLogs(ctx, dataDir, siteID, query, status, limit, true, window...)
}

// Both sides of the fleet transport enforce list vs single-record disclosure.
// A detail never carries the custom line or URL parameters.
func (e *AccessEntry) RedactRemote(detailID string) {
	e.URI, _, _ = strings.Cut(e.URI, "?")
	e.Origin, _, _ = strings.Cut(e.Origin, "?")
	e.Line = ""
	if detailID == "" || detailID != e.ID {
		e.UserAgent = ""
	} else {
		e.UserAgent = clip(e.UserAgent, 512)
	}

}

func (m *Manager) readAccessLogs(ctx context.Context, dataDir, siteID, query string, status, limit int, remote bool, windows ...model.LogWindow) (AccessPage, error) {
	a := &m.access
	page := AccessPage{Items: []AccessEntry{}, Windowed: true}
	var window model.LogWindow
	if len(windows) > 0 {
		window = windows[0]
	}
	if !ValidLogWindow(window) {
		return page, errors.New("invalid log window")
	}
	var barrier chan struct{}
	a.mu.Lock()
	if a.queue != nil && !a.closed {
		barrier = make(chan struct{})
		select {
		case a.queue <- logItem{barrier: barrier}:
		default:
			barrier = nil
			page.Limited = true
		}
	}
	a.mu.Unlock()
	if barrier != nil {
		select {
		case <-ctx.Done():
			return page, ctx.Err()
		case <-barrier:
		}
	}
	page.Dropped, page.WriteErrors = a.dropped.Load(), a.writeErrors.Load()
	files, err := segments(accessDir(dataDir, siteID))
	if err != nil {
		return page, err
	}
	query = strings.ToLower(query)
	budget := int64(8 << 20)
	// A row cursor ends exactly at the requested JSON record, even after appends.
	// Never fall back to a neighbouring row or rescan history for a stale cursor.
	if window.DetailID != "" {
		budget = 256 << 10
	}

	// The cursor is a position within a segment, never a user-provided path.
	// Appends and rotation do not shift the next page. Re-read the boundary
	// line if an 8 MiB scan stops in the middle of a JSON record.
	name, off, _ := strings.Cut(window.Cursor, ":")
	offset, _ := strconv.ParseInt(off, 10, 64)
	if name != "" {
		i := slices.IndexFunc(files, func(path string) bool { return filepath.Base(path) == name })
		if i < 0 {
			return page, errors.New("访问日志已轮转过期，请重新查询")
		}
		files = files[i:]
	}
	for index, path := range files {
		if err := ctx.Err(); err != nil {
			return page, err
		}
		f, err := os.Open(path)
		if err != nil {
			return page, err
		}
		info, err := f.Stat()
		if err != nil {
			f.Close()
			return page, err
		}
		stop := info.Size()
		if index == 0 && name != "" && offset >= 0 {
			if offset > stop {
				f.Close()
				return page, errors.New("访问日志已变更，请重新查询")
			}
			stop = offset
		}
		start := max(int64(0), stop-budget)
		buf, err := io.ReadAll(io.NewSectionReader(f, start, stop-start))
		f.Close()
		if err != nil {
			return page, err
		}
		budget -= int64(len(buf))
		if window.DetailID != "" {
			end := bytes.LastIndexByte(buf, '\n')
			if end < 0 && start != 0 {
				return page, nil
			}
			var e AccessEntry
			if json.Unmarshal(buf[end+1:], &e) != nil || e.ID != window.DetailID {
				return page, nil
			}
			if remote {
				e.RedactRemote(window.DetailID)
			}
			if e.IP != "" {
				e.Country, _ = geoip.Lookup(e.IP)
			} else {
				e.Country = "ZZ"
			}
			page.Items = append(page.Items, e)
			return page, nil
		}
		cursor := func(pos int64) string { return filepath.Base(path) + ":" + strconv.FormatInt(pos, 10) }
		for len(buf) > 0 {
			if err := ctx.Err(); err != nil {
				return page, err
			}
			before := start + int64(len(buf))
			end := bytes.LastIndexByte(buf, '\n')
			if end < 0 && start > 0 {
				if before == stop && budget == 0 && stop-start == 8<<20 {
					return page, errors.New("访问日志单行过长")
				}
				page.Next = cursor(before)
				page.Limited = true
				return page, nil
			}
			line := buf[end+1:]
			if end < 0 {
				buf = nil
			} else {
				buf = buf[:end]
			}
			if len(line) == 0 {
				continue
			}
			var e AccessEntry
			if json.Unmarshal(line, &e) != nil || status != 0 && status != e.Status {
				continue
			}
			if remote {
				e.RedactRemote("")
			}
			if window.Start != 0 && e.Time.UnixNano() < window.Start || window.End != 0 && e.Time.UnixNano() > window.End ||
				window.Method != "" && window.Method != e.Method || window.EventID != "" && window.EventID != e.EventID {
				continue
			}
			if query != "" && !strings.Contains(strings.ToLower(e.IP+" "+e.Host+" "+e.URI+" "+e.Method+" "+e.Origin+" "+e.ID+" "+e.EventID), query) {
				continue
			}
			if e.IP != "" {
				e.Country, _ = geoip.Lookup(e.IP)
			} else {
				e.Country = "ZZ"
			}
			if window.Country != "" && e.Country != window.Country {
				continue
			}
			if len(page.Items) >= limit {
				page.Next = cursor(before)
				page.Limited = true
				return page, nil
			}
			if remote && e.ID != "" {
				e.DetailCursor = cursor(before)
			}
			page.cursors = append(page.cursors, cursor(before))
			page.Items = append(page.Items, e)
		}
		if budget <= 0 && index+1 < len(files) {
			page.Next = filepath.Base(files[index+1]) + ":-1"
			page.Limited = true
			break
		}
	}
	return page, nil
}

var requestIDPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)

func ValidLogWindow(w model.LogWindow) bool {
	if w.DetailID != "" && (!requestIDPattern.MatchString(w.DetailID) || w.Cursor == "" || w.Country != "" || w.Method != "" || w.EventID != "" || w.Start != 0 || w.End != 0) {
		return false
	}
	if len(w.Country) > 16 || len(w.Method) > 64 || len(w.EventID) > 256 || w.Start != 0 && w.End != 0 && w.Start > w.End {
		return false
	}
	if w.Cursor == "" {
		return true
	}
	name, pos, _ := strings.Cut(w.Cursor, ":")
	n, err := strconv.ParseInt(pos, 10, 64)
	return segmentName.MatchString(name) && err == nil && n >= -1 && (w.DetailID == "" || n > 0) && len(pos) <= 20
}

// Preserve a continuation when a remote report hits its byte budget.
func (p *AccessPage) Trim(n int) {
	p.Next = p.cursors[n]
	p.Items = p.Items[:n]
	p.Limited = true
}
