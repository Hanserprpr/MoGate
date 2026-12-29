package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mogate/internal/model"
)

type timingRecorder struct {
	*testSink
	samples chan model.RequestTiming
}

func (s *timingRecorder) RecordTiming(_ string, _ bool, sample model.RequestTiming) {
	s.samples <- sample
}

func setupTiming(t *testing.T) (*Manager, func(int, string) model.RequestTiming) {
	t.Helper()
	m, sink := setup(t)
	s := &timingRecorder{sink, make(chan model.RequestTiming, 16)}
	m.sink = s
	return m, func(status int, kind string) model.RequestTiming {
		t.Helper()
		select {
		case sample := <-s.samples:
			if sample.Status != status || sample.Kind != kind || sample.Total < sample.WAF+sample.Origin || sink.requests.Load() != 0 {
				t.Fatalf("want %d %q, got %+v, legacy calls %d", status, kind, sample, sink.requests.Load())
			}
			return sample
		case <-time.After(4 * time.Second):
			t.Fatal("missing request timing")
			return model.RequestTiming{}
		}
	}
}

func TestTimingCancelledClientAndCommittedResponse(t *testing.T) {
	m, take := setupTiming(t)
	started := make(chan struct{}, 1)
	site := siteFor(t, localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/events" {
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			w.WriteHeader(200)
			fmt.Fprintln(w, "data: hello")
			w.(http.Flusher).Flush()
		} else {
			started <- struct{}{}
		}
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
			t.Error("origin was not cancelled")
		}
	}))
	dir := t.TempDir()
	site.Web = &model.WebConfig{AccessLog: &model.AccessLogConfig{KeepDays: 2}, HTTPPolicy: model.HTTPPolicy{Proxy: model.ProxyOptions{SendTimeoutSec: 2, ReadTimeoutSec: 3}}}
	if err := m.ReloadConfig([]model.Site{site}, *m.settings.Load(), dir, nil); err != nil {
		t.Fatal(err)
	}
	disconnect := func(path string) {
		t.Helper()
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", site.ListenPort), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: app.local\r\n\r\n", path); err != nil {
			t.Fatal(err)
		}
		if path == "/events" {
			res, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil || res.StatusCode != 200 {
				t.Fatal("missing SSE response", err)
			}
		} else {
			select {
			case <-started:
			case <-time.After(3 * time.Second):
				t.Fatal("origin did not receive poll")
			}
		}
	}
	disconnect("/message-bus/abc123/poll?last=1")
	if s := take(499, "long_poll"); !s.WAFMeasured || !s.OriginMeasured {
		t.Fatal(s)
	}
	disconnect("/events")
	take(200, "sse")
	for until := time.Now().Add(2 * time.Second); ; {
		page, err := m.AccessLogs(t.Context(), dir, site.ID, "", 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(page.Items) == 2 {
			got := map[int]bool{}
			for _, v := range page.Items {
				got[v.Status] = true
			}
			if !got[499] || !got[200] {
				t.Fatal(page.Items)
			}
			break
		}
		if time.Now().After(until) {
			t.Fatal("missing access logs", page)
		}
		time.Sleep(time.Millisecond)
	}
}

type timingTransport func(*http.Request) (*http.Response, error)

func (fn timingTransport) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestTimingCancelDuringAuthorization(t *testing.T) {
	m, take := setupTiming(t)
	site := siteFor(t, "http://127.0.0.1:1")
	site.Web = &model.WebConfig{HTTPPolicy: model.HTTPPolicy{Auth: &model.ExternalAuth{URL: "http://127.0.0.1:2"}}}
	load(t, m, site)
	key := endpoint{port: site.ListenPort}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	(*m.routes.Load())[key].only.authTransport = timingTransport(func(r *http.Request) (*http.Response, error) {
		cancel()
		return nil, r.Context().Err()
	})
	w := httptest.NewRecorder()
	m.serve(key, w, httptest.NewRequestWithContext(ctx, "GET", "http://app.local/private", nil))
	if s := take(499, ""); s.OriginMeasured || w.Body.Len() != 0 {
		t.Fatal("cancelled authorization misreported as origin failure", s, w.Body.String())
	}
}

func TestTimingCommittedStatus(t *testing.T) {
	for _, want := range []int{200, 201, 504} {
		ctx, cancel := context.WithCancel(t.Context())
		status := 200
		dst := httptest.NewRecorder()
		w := &statusWriter{ResponseWriter: dst, status: &status, client: ctx}
		if want == 200 {
			if err := http.NewResponseController(w).Flush(); err != nil {
				cancel()
				t.Fatal(err)
			}
		} else {
			w.WriteHeader(want)
		}
		cancel()
		w.WriteHeader(502)
		if !w.committed || status != want || dst.Code != want {
			t.Fatal("committed response was overwritten", status, dst.Code)
		}
	}
}

func TestTimingTransportErrors(t *testing.T) {
	m, take := setupTiming(t)
	site := siteFor(t, "http://127.0.0.1:1")
	site.Web = &model.WebConfig{HTTPPolicy: model.HTTPPolicy{Proxy: model.ProxyOptions{SendTimeoutSec: 1, ReadTimeoutSec: 1}}}
	load(t, m, site)
	key := endpoint{port: site.ListenPort}
	route := (*m.routes.Load())[key].only
	route.policy.transport = timingTransport(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/send":
			select {
			case <-r.Context().Done():
				return nil, r.Context().Err()
			case <-time.After(3 * time.Second):
				return nil, errors.New("timer failed")
			}
		case "/timeout":
			return nil, fmt.Errorf("response headers: %w", context.DeadlineExceeded)
		case "/upstream-cancel":
			return nil, context.Canceled
		default:
			return nil, errors.New("connection refused")
		}
	})
	for path, status := range map[string]int{"/send": 504, "/timeout": 504, "/upstream-cancel": 502, "/failure": 502} {
		w := httptest.NewRecorder()
		m.serve(key, w, httptest.NewRequest("GET", "http://app.local"+path, nil))
		if w.Code != status {
			t.Fatal(path, w.Code)
		}
		s := take(status, "")
		if !s.OriginMeasured || path == "/send" && s.Origin < 900*time.Millisecond {
			t.Fatal(path, s)
		}
	}
}

func TestTimingPhases(t *testing.T) {
	m, take := setupTiming(t)
	site := siteFor(t, localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(15 * time.Millisecond)
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		time.Sleep(30 * time.Millisecond)
		io.WriteString(w, "ok")
	}))
	site.Web = &model.WebConfig{HTTPPolicy: model.HTTPPolicy{Proxy: model.ProxyOptions{Buffering: "on"}, Cache: &model.ProxyCache{TTL: 60}}}
	load(t, m, site)
	fetchPath(t, site, "GET", "/regular", 200)
	if s := take(200, ""); !s.WAFMeasured || !s.OriginMeasured || s.Origin < 10*time.Millisecond || s.Total-s.Origin-s.WAF < 20*time.Millisecond {
		t.Fatal(s)
	}
	fetchPath(t, site, "GET", "/regular", 200)
	if s := take(200, ""); !s.WAFMeasured || s.OriginMeasured || s.Origin != 0 {
		t.Fatal(s)
	}
	site.Mode = "bypass"
	load(t, m, site)
	fetchPath(t, site, "GET", "/bypass", 200)
	if s := take(200, ""); s.WAFMeasured || s.WAF != 0 || !s.OriginMeasured {
		t.Fatal(s)
	}
	site.Mode = "maintenance"
	site.Maintenance.AllowIPs = []string{"203.0.113.0/24"}
	load(t, m, site)
	fetchPath(t, site, "GET", "/unavailable", 503)
	if s := take(503, ""); s.WAFMeasured || s.OriginMeasured {
		t.Fatal(s)
	}
}

func TestRequestKind(t *testing.T) {
	for _, tc := range []struct {
		path   string
		status int
		want   string
	}{
		{"/chat", 101, "websocket"},
		{"/chat", 403, ""},
		{"/community/message-bus/123/poll", 200, "long_poll"},
		{"/message-bus/123/poll/x", 200, ""},
		{"/message-bus//poll", 200, ""},
		{"/api/poll", 200, ""},
	} {
		r := httptest.NewRequest("POST", "http://app.local"+tc.path, strings.NewReader(""))
		r.Header.Set("Upgrade", "websocket")
		if got := requestKind(r, tc.status, nil); got != tc.want {
			t.Error(tc.path, got)
		}
	}
}
