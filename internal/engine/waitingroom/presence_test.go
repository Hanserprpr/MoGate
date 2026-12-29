package waitingroom

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"mogate/internal/model"
)

func presenceRequest(pass *http.Cookie) *http.Request {
	r := httptest.NewRequest("POST", "https://example.test"+HeartbeatPath, nil)
	r.Header.Set("X-MoGate-Presence", "1")
	r.Header.Set("Origin", "https://example.test")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if pass != nil {
		r.AddCookie(pass)
	}
	return r
}

func beat(t *testing.T, m *Manager, site model.Site, ip string, r *http.Request, want int) *http.Cookie {
	t.Helper()
	w := httptest.NewRecorder()
	m.Heartbeat(w, r, site, ip)
	if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("heartbeat: status %d, want %d, headers %v", w.Code, want, w.Header())
	}
	if want == 204 {
		cookies := w.Result().Cookies()
		if len(cookies) != 1 || cookies[0].Name != passName || cookies[0].Secure != (r.TLS != nil) || !cookies[0].HttpOnly {
			t.Fatal("missing or invalid pass renewal")
		}
		return cookies[0]
	}
	if len(w.Result().Cookies()) != 0 {
		t.Fatal("failed heartbeat set a cookie")
	}
	return nil
}

func occupancyCheck(t *testing.T, m *Manager, site model.Site, active, online, queued int) {
	t.Helper()
	s := m.Stats(site)
	if s.OnlineUsers == nil || *s.OnlineUsers != online || s.ActiveUsers != active || s.QueuedUsers != queued {
		t.Fatalf("expected %d passes, %d present, %d queued; got %+v", active, online, queued, s)
	}
}

func TestPresenceWindowAndSessionLease(t *testing.T) {
	m, site, advance := setup()
	site.WaitingRoom.SessionTTLSec = 90
	site.WaitingRoom.QueueTimeoutSec = 120
	occupancyCheck(t, m, site, 0, 0, 0)
	w, _ := visit(m, site, "/", "a")
	pass := findCookie(t, w, passName)
	visit(m, site, "/", "b")
	occupancyCheck(t, m, site, 1, 0, 1)
	select {
	case <-m.Changes():
	default:
		t.Fatal("admission and queue did not notify")
	}
	advance(10)
	pass = beat(t, m, site, "a", presenceRequest(pass), 204)
	select {
	case <-m.Changes():
	default:
		t.Fatal("first heartbeat did not notify")
	}
	advance(5)
	pass = beat(t, m, site, "a", presenceRequest(pass), 204)
	select {
	case <-m.Changes():
		t.Fatal("duplicate heartbeat changed occupancy")
	default:
	}
	advance(44)
	occupancyCheck(t, m, site, 1, 1, 1)
	advance(1)
	occupancyCheck(t, m, site, 1, 0, 1)
	select {
	case <-m.Changes():
	default:
		t.Fatal("expired presence did not notify")
	}
	for _, path := range []string{"/api/poll", StatusPath} {
		w, _ := visit(m, site, path, "a", pass)
		if len(w.Result().Cookies()) != 0 {
			t.Fatal("background request prolonged pass", path)
		}
	}
	advance(44)
	occupancyCheck(t, m, site, 1, 0, 1)
	advance(1)
	beat(t, m, site, "a", presenceRequest(pass), 409)
	occupancyCheck(t, m, site, 0, 0, 1)
}

func TestPresenceOnlyPassCanRenew(t *testing.T) {
	m, site, advance := setup()
	beat(t, m, site, "a", presenceRequest(nil), 409)
	if len(m.rooms) != 0 {
		t.Fatal("anonymous heartbeat created a room")
	}
	w, _ := visit(m, site, "/", "a")
	pass := findCookie(t, w, passName)
	w, _ = visit(m, site, "/", "b")
	ticket := findCookie(t, w, ticketName)
	advance(9)
	beat(t, m, site, "b", presenceRequest(ticket), 409)
	beat(t, m, site, "a", presenceRequest(tamper(pass)), 409)
	beat(t, m, site, "other", presenceRequest(pass), 409)
	occupancyCheck(t, m, site, 1, 0, 1)
	pass = beat(t, m, site, "a", presenceRequest(pass), 204)
	advance(9)
	occupancyCheck(t, m, site, 1, 1, 1)
	advance(1)
	beat(t, m, site, "b", presenceRequest(ticket), 409)
	occupancyCheck(t, m, site, 0, 0, 1)
	st, w := poll(t, m, site, "b", ticket)
	if !st.Admitted {
		t.Fatal("valid status poll did not promote ticket")
	}
	pass = findCookie(t, w, passName)
	beat(t, m, site, "b", presenceRequest(pass), 204)
	m.Clear(site.ID)
	beat(t, m, site, "b", presenceRequest(pass), 409)
	occupancyCheck(t, m, site, 0, 0, 0)
}

func TestPresenceOriginAndMethod(t *testing.T) {
	m, site, _ := setup()
	w, _ := visit(m, site, "/", "a")
	pass := findCookie(t, w, passName)
	for _, tc := range []struct {
		origin, fetch string
		tls           bool
		want          int
	}{
		{"https://example.test:443", "same-origin", true, 204},
		{"https://EXAMPLE.test", "", true, 204},
		{"https://example.test", "same-origin", false, 204},
		{"http://example.test:80", "same-origin", false, 204},
		{"", "same-origin", true, 204},
		{"", "", true, 403},
		{"http://example.test", "same-origin", true, 403},
		{"https://example.test:8443", "same-origin", true, 403},
		{"https://example.test/extra", "same-origin", true, 403},
		{"https://example.test", "cross-site", true, 403},
		{"https://example.test", "same-site", true, 403},
		{"https://example.test.attacker.test", "", true, 403},
		{"https://bad@example.test", "", true, 403},
		{"null", "", true, 403},
	} {
		req := presenceRequest(pass)
		req.Header.Del("Origin")
		req.Header.Del("Sec-Fetch-Site")
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		if tc.fetch != "" {
			req.Header.Set("Sec-Fetch-Site", tc.fetch)
		}
		if !tc.tls {
			req.TLS = nil
		}
		beat(t, m, site, "a", req, tc.want)
	}
	for _, header := range []string{"Origin", "Sec-Fetch-Site", "X-MoGate-Presence"} {
		r := presenceRequest(pass)
		r.Header.Add(header, r.Header.Get(header))
		beat(t, m, site, "a", r, 403)
	}
	r := presenceRequest(pass)
	r.Header.Del("X-MoGate-Presence")
	beat(t, m, site, "a", r, 403)
	r.Method = "GET"
	beat(t, m, site, "a", r, 405)
	site.Mode = "bypass"
	beat(t, m, site, "a", presenceRequest(pass), 410)
	site.Mode = "protect"
	site.WaitingRoom.Enabled = false
	beat(t, m, site, "a", presenceRequest(pass), 410)
}

func TestPresenceNavigationAndExpiryOrder(t *testing.T) {
	m, site, advance := setup()
	site.WaitingRoom.SessionTTLSec = 90
	site.WaitingRoom.MaxConcurrent = 2
	open := func(ip string) *http.Cookie {
		w, _ := visit(m, site, "/", ip)
		return beat(t, m, site, ip, presenceRequest(findCookie(t, w, passName)), 204)
	}
	a := open("a")
	advance(10)
	b := open("b")
	advance(5)
	r := httptest.NewRequest("GET", "https://example.test/other", nil)
	r.AddCookie(a)
	r.Header.Set("Accept", "text/html")
	r.Header.Set("Sec-Fetch-Mode", "cors")
	w := httptest.NewRecorder()
	if m.Handle(w, r, site, "a", "") || len(w.Result().Cookies()) != 0 {
		t.Fatal("background fetch refreshed session")
	}
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Sec-Fetch-Dest", "document")
	w = httptest.NewRecorder()
	if m.Handle(w, r, site, "a", "") || findCookie(t, w, passName).Value == a.Value {
		t.Fatal("document failed to renew")
	}
	advance(30)
	occupancyCheck(t, m, site, 2, 1, 0)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			w := httptest.NewRecorder()
			m.Heartbeat(w, presenceRequest(b), site, "b")
			if w.Code != 204 {
				t.Errorf("concurrent heartbeat returned %d", w.Code)
			}
		})
	}
	wg.Wait()
	occupancyCheck(t, m, site, 2, 1, 0)
	site.WaitingRoom.MaxConcurrent = 1
	occupancyCheck(t, m, site, 1, 1, 0)
	site.WaitingRoom.SessionTTLSec = 1
	occupancyCheck(t, m, site, 1, 1, 0)
	advance(1)
	occupancyCheck(t, m, site, 0, 0, 0)
}
