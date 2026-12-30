package waitingroom

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mogate/internal/model"
)

func setup() (*Manager, model.Site, func(int)) {
	m := New()
	now := time.Unix(1700000000, 0)
	m.now = func() time.Time { return now }
	c := model.DefaultWaitingRoom()
	c.Enabled, c.MaxConcurrent, c.SessionTTLSec, c.QueueTimeoutSec = true, 1, 10, 60
	return m, model.Site{ID: "demo", Enabled: true, Mode: "protect", WaitingRoom: c}, func(sec int) { now = now.Add(time.Duration(sec) * time.Second) }
}

func visit(m *Manager, site model.Site, path, ip string, cookies ...*http.Cookie) (*httptest.ResponseRecorder, bool) {
	req := httptest.NewRequest("GET", "https://example.test"+path, nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	handled := m.Handle(w, req, site, ip, model.PageThemeSafeLine)
	return w, handled
}

func findCookie(t *testing.T, w *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" {
				t.Fatalf("unsafe cookie: %+v", c)
			}
			return c
		}
	}
	t.Fatalf("missing cookie %s", name)
	return nil
}

func poll(t *testing.T, m *Manager, site model.Site, ip string, cookies ...*http.Cookie) (status, *httptest.ResponseRecorder) {
	t.Helper()
	w, handled := visit(m, site, StatusPath, ip, cookies...)
	var s status
	if !handled || w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" || json.Unmarshal(w.Body.Bytes(), &s) != nil {
		t.Fatalf("bad status response: %+v", w)
	}
	return s, w
}

func TestConcurrentCap(t *testing.T) {
	m, site, _ := setup()
	const users, capacity = 240, 13
	site.WaitingRoom.MaxConcurrent = capacity
	var passed, queued atomic.Int32
	var wg sync.WaitGroup
	for i := range users {
		wg.Go(func() {
			w, handled := visit(m, site, "/", fmt.Sprint(i))
			if handled {
				queued.Add(1)
				findCookie(t, w, ticketName)
			} else {
				passed.Add(1)
				findCookie(t, w, passName)
			}
		})
	}
	wg.Wait()
	s := m.Stats(site)
	if passed.Load() != capacity || queued.Load() != users-capacity || s.ActiveUsers != capacity || s.QueuedUsers != users-capacity {
		t.Fatalf("passed %d queued %d stats %+v", passed.Load(), queued.Load(), s)
	}
}

func TestFIFOPromotionAndHeartbeat(t *testing.T) {
	m, site, advance := setup()
	w, handled := visit(m, site, "/", "active")
	if handled {
		t.Fatal("first request queued")
	}
	pass := findCookie(t, w, passName)
	w, _ = visit(m, site, "/", "first")
	first := findCookie(t, w, ticketName)
	w, _ = visit(m, site, "/", "second")
	second := findCookie(t, w, ticketName)
	w, handled = visit(m, site, "/", "second", second)
	if !handled || len(w.Result().Cookies()) != 0 || !strings.Contains(w.Body.String(), "前方还有 1 人") {
		t.Fatal("ticket lost on refresh")
	}
	advance(6)
	w, handled = visit(m, site, "/", "active", pass)
	if handled || len(w.Result().Cookies()) != 0 {
		t.Fatal("business request must not extend the provisional lease")
	}
	if beat(t, m, site, "active", presenceRequest(pass), 204).Value == pass.Value {
		t.Fatal("heartbeat did not renew")
	}
	advance(4)
	s, _ := poll(t, m, site, "first", first)
	if s.Admitted || s.Position != 1 || s.EstimatedWaitSec != 6 || s.ActiveUsers != 1 || s.MaxConcurrent != 1 {
		t.Fatalf("position: %+v", s)
	}
	advance(6)
	s, _ = poll(t, m, site, "second", second)
	if s.Admitted || s.Position != 2 || s.ActiveUsers != 0 {
		t.Fatalf("FIFO skipped: %+v", s)
	}
	if _, handled := visit(m, site, "/", "third"); !handled {
		t.Fatal("newcomer jumped queue")
	}
	s, w = poll(t, m, site, "first", first)
	if !s.Admitted || s.Position != 0 || s.EstimatedWaitSec != 0 || s.ActiveUsers != 1 || findCookie(t, w, ticketName).MaxAge != -1 {
		t.Fatalf("promotion: %+v", s)
	}
	if _, handled := visit(m, site, "/", "first", findCookie(t, w, passName)); handled {
		t.Fatal("promoted pass rejected")
	}
	advance(10)
	s, _ = poll(t, m, site, "second", second)
	if stats := m.Stats(site); !s.Admitted || stats.Promoted != 2 || stats.AvgWaitSec != 21 || stats.QueuedUsers != 1 || stats.ActiveUsers != 1 {
		t.Fatalf("promotion: %+v %+v", s, stats)
	}
}

func tamper(c *http.Cookie) *http.Cookie {
	copy := *c
	b := []byte(copy.Value)
	if b[22] == 'a' {
		b[22] = 'b'
	} else {
		b[22] = 'a'
	}
	copy.Value = string(b)
	return &copy
}

func TestCookieScopeExpiryAndClear(t *testing.T) {
	m, site, advance := setup()
	w, _ := visit(m, site, "/", "ip")
	pass := findCookie(t, w, passName)
	w, _ = visit(m, site, "/", "other")
	ticket := findCookie(t, w, ticketName)
	second := site
	second.ID = "other"
	visit(m, second, "/", "ip")
	for _, tc := range []struct {
		site   model.Site
		ip     string
		cookie *http.Cookie
	}{
		{site, "ip", tamper(pass)}, {site, "bad", pass}, {second, "ip", pass}, {site, "other", tamper(ticket)}, {site, "bad", ticket}, {second, "other", ticket}, {site, "ip", &http.Cookie{Name: ticketName, Value: pass.Value}},
	} {
		if s, w := poll(t, m, tc.site, tc.ip, tc.cookie); s.Admitted || s.Position != 0 || len(w.Result().Cookies()) != 0 {
			t.Fatalf("invalid cookie accepted: %+v", s)
		}
	}
	m.Clear(site.ID)
	if s := m.Stats(site); s.ActiveUsers != 0 || s.QueuedUsers != 0 || s.AvgWaitSec != 0 || m.Stats(second).ActiveUsers != 1 {
		t.Fatalf("clear: %+v", s)
	}
	visit(m, site, "/", "ip")
	visit(m, site, "/", "other")
	if s, _ := poll(t, m, site, "ip", pass); s.Admitted {
		t.Fatal("old pass survived clear")
	}
	if s, _ := poll(t, m, site, "other", ticket); s.Position != 0 {
		t.Fatal("old ticket survived clear")
	}
	advance(60)
	if s := m.Stats(site); s.ActiveUsers != 0 || s.QueuedUsers != 0 {
		t.Fatalf("expired state retained: %+v", s)
	}
}

func TestExpiredTicketCannotUseVacancy(t *testing.T) {
	m, site, advance := setup()
	site.WaitingRoom.QueueTimeoutSec = 6
	w, _ := visit(m, site, "/", "a")
	pass := findCookie(t, w, passName)
	w, _ = visit(m, site, "/", "b")
	expired := findCookie(t, w, ticketName)
	advance(5)
	w, _ = visit(m, site, "/", "c")
	current := findCookie(t, w, ticketName)
	advance(5)
	if s, _ := poll(t, m, site, "b", expired); s.Admitted || s.Position != 0 {
		t.Fatalf("expired ticket: %+v", s)
	}
	if s, _ := poll(t, m, site, "a", pass); s.Admitted {
		t.Fatal("expired pass")
	}
	if s, _ := poll(t, m, site, "c", current); !s.Admitted {
		t.Fatalf("live ticket not promoted: %+v", s)
	}
}

func TestPagePathsAndReload(t *testing.T) {
	m, site, _ := setup()
	c := &site.WaitingRoom
	c.PathPattern = "/sale/*/buy"
	c.CustomTitle = "<script>bad()</script>"
	c.CustomSubtitle = "排队提示"
	if w, handled := visit(m, site, "/elsewhere", "a"); handled || len(w.Result().Cookies()) != 0 {
		t.Fatal("wrong path intercepted")
	}
	visit(m, site, "/sale/a/b/buy", "a")
	w, handled := visit(m, site, "/sale/b/buy", "b")
	body := w.Body.String()
	if !handled || w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(body, c.CustomTitle) {
		t.Fatalf("page response: %+v", w)
	}
	for _, marker := range []string{"&lt;script&gt;bad()", "排队提示", "前方还有 0 人", "预计等待 10 秒", StatusPath, "setTimeout(poll,2000)", "location.reload()", "墨关 MoGate"} {
		if !strings.Contains(body, marker) {
			t.Fatalf("missing %q in %s", marker, body)
		}
	}
	m.Retain([]model.Site{site})
	if s := m.Stats(site); s.ActiveUsers != 1 || s.QueuedUsers != 1 {
		t.Fatalf("unrelated reload lost state: %+v", s)
	}
	c.Enabled = false
	m.Retain([]model.Site{site})
	if m.Stats(site).ActiveUsers != 0 {
		t.Fatal("disabled room retained")
	}
	if s, _ := poll(t, m, site, "b"); !s.Admitted {
		t.Fatal("disabled room kept users waiting")
	}
	req := httptest.NewRequest("POST", StatusPath, nil)
	w = httptest.NewRecorder()
	if !m.Handle(w, req, site, "ip", model.PageThemeSafeLine) || w.Code != 405 {
		t.Fatal("unexpected POST status")
	}
}

func TestConcurrentPromotionOnlyOnce(t *testing.T) {
	m, site, advance := setup()
	visit(m, site, "/", "active")
	w, _ := visit(m, site, "/", "first")
	first := findCookie(t, w, ticketName)
	w, _ = visit(m, site, "/", "second")
	second := findCookie(t, w, ticketName)
	advance(10)
	var promoted atomic.Int32
	var wg sync.WaitGroup
	for range 64 {
		wg.Go(func() {
			if s, _ := poll(t, m, site, "first", first); s.Admitted {
				promoted.Add(1)
			}
		})
		wg.Go(func() {
			if s, _ := poll(t, m, site, "second", second); s.Admitted {
				t.Error("second promoted before next vacancy")
			}
		})
	}
	wg.Wait()
	if s := m.Stats(site); s.ActiveUsers != 1 || s.QueuedUsers != 1 || promoted.Load() != 1 {
		t.Fatalf("double admission: %+v, promotions %d", s, promoted.Load())
	}
}

func TestCapacityAndTTLReduction(t *testing.T) {
	m, site, advance := setup()
	site.WaitingRoom.MaxConcurrent = 2
	visit(m, site, "/", "a")
	visit(m, site, "/", "b")
	w, _ := visit(m, site, "/", "c")
	ticket := findCookie(t, w, ticketName)
	advance(1)
	site.WaitingRoom.MaxConcurrent = 1
	site.WaitingRoom.QueueTimeoutSec = 5
	site.WaitingRoom.SessionTTLSec = 2
	if s := m.Stats(site); s.ActiveUsers != 1 || s.QueuedUsers != 1 {
		t.Fatalf("new cap: %+v", s)
	}
	visit(m, site, "/", "d")
	advance(2)
	if s, _ := poll(t, m, site, "c", ticket); !s.Admitted {
		t.Fatalf("TTL reduction: %+v", s)
	}
	advance(3)
	if s := m.Stats(site); s.ActiveUsers != 0 || s.QueuedUsers != 0 {
		t.Fatalf("expired: %+v", s)
	}
}

func TestStripCookies(t *testing.T) {
	h := http.Header{"Cookie": {`app="quoted"; __mogate_wr_ticket=private`, `__mogate_wr_pass=private; name=x=y`}}
	StripCookies(h)
	if got := strings.Join(h.Values("Cookie"), "; "); got != `app="quoted"; name=x=y` {
		t.Fatal(got)
	}
}

func TestOccupancySignalCoalescesWithoutBlockingRequests(t *testing.T) {
	m, site, advance := setup()
	check := func(want bool) {
		t.Helper()
		select {
		case <-m.Changes():
			if !want {
				t.Fatal("unexpected occupancy signal")
			}
		default:
			if want {
				t.Fatal("missing occupancy signal")
			}
		}
	}
	w, _ := visit(m, site, "/", "a")
	pass := findCookie(t, w, passName)
	check(true)
	visit(m, site, "/", "a", pass)
	check(false)
	w, _ = visit(m, site, "/", "b")
	ticket := findCookie(t, w, ticketName)
	visit(m, site, "/", "c")
	check(true)
	check(false)
	poll(t, m, site, "b", ticket)
	check(false)
	advance(11)
	poll(t, m, site, "b", ticket)
	check(true)
	m.Clear(site.ID)
	check(true)
}
