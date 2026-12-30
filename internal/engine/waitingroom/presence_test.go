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
	occupancyCheck(t, m, site, 0, 0, 1)
	select {
	case <-m.Changes():
	default:
		t.Fatal("expired presence did not notify")
	}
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
	if m.Handle(w, r, site, "a", "") || len(w.Result().Cookies()) != 0 {
		t.Fatal("navigation must not renew the foreground lease")
	}
	for _, path := range []string{"/api/poll", StatusPath} {
		w, _ := visit(m, site, path, "a", a)
		if len(w.Result().Cookies()) != 0 {
			t.Fatal("background request prolonged pass", path)
		}
	}
	advance(30)
	occupancyCheck(t, m, site, 1, 1, 0)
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
	visit(m, site, "/", "pending")
	occupancyCheck(t, m, site, 2, 1, 0)
	site.WaitingRoom.MaxConcurrent = 1
	occupancyCheck(t, m, site, 1, 1, 0)
	site.WaitingRoom.SessionTTLSec = 1
	occupancyCheck(t, m, site, 1, 1, 0)
	advance(1)
	occupancyCheck(t, m, site, 0, 0, 0)
}

func TestPresenceRecoveryFIFO(t *testing.T) {
	m, site, advance := setup()
	recoverPass := func(cookie *http.Cookie, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := presenceRequest(cookie)
		req.Header.Set(RecoveryHeader, "1")
		w := httptest.NewRecorder()
		m.Recover(w, req, site, "student")
		if w.Code != want || w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("recovery: %v", w)
		}
		return w
	}
	first, _ := visit(m, site, "/quiz", "student")
	expired := findCookie(t, first, passName)
	advance(10)
	beat(t, m, site, "student", presenceRequest(expired), 409)
	occupancyCheck(t, m, site, 0, 0, 0)
	pass := findCookie(t, recoverPass(expired, 204), passName)
	pass = beat(t, m, site, "student", presenceRequest(pass), 204)
	recoverPass(pass, 204) // another tab already recovered
	occupancyCheck(t, m, site, 1, 1, 0)

	m.Clear(site.ID)
	beat(t, m, site, "student", presenceRequest(pass), 409)
	visit(m, site, "/", "busy")
	ahead, _ := visit(m, site, "/", "ahead")
	ticket := findCookie(t, recoverPass(pass, 202), ticketName)
	recoverPass(ticket, 202)
	occupancyCheck(t, m, site, 1, 0, 2)
	advance(10)
	if s, _ := poll(t, m, site, "student", ticket); s.Admitted || s.Position != 2 {
		t.Fatal("recovery skipped earlier ticket", s)
	}
	if s, _ := poll(t, m, site, "ahead", findCookie(t, ahead, ticketName)); !s.Admitted {
		t.Fatal("earlier ticket lost its slot", s)
	}
	advance(10)
	s, w := poll(t, m, site, "student", ticket)
	if !s.Admitted || findCookie(t, w, ticketName).MaxAge != -1 {
		t.Fatal("recovery not promoted", s)
	}
	beat(t, m, site, "student", presenceRequest(findCookie(t, w, passName)), 204)
	occupancyCheck(t, m, site, 1, 1, 0)
}

func TestPresenceRecoveryValidation(t *testing.T) {
	m, site, _ := setup()
	for _, tc := range []struct {
		want int
		edit func(*http.Request)
	}{
		{405, func(r *http.Request) { r.Method = "GET" }},
		{403, func(r *http.Request) { r.Header.Set("Origin", "https://other.test") }},
		{403, func(r *http.Request) { r.Header.Del("X-MoGate-Presence") }},
		{400, func(r *http.Request) { r.Header.Del(RecoveryHeader) }},
		{400, func(r *http.Request) { r.Header.Add(RecoveryHeader, "1") }},
		{400, func(r *http.Request) { r.ContentLength = 1 }},
		{410, func(r *http.Request) { site.WaitingRoom.Enabled = false }},
	} {
		req := presenceRequest(nil)
		req.Header.Set(RecoveryHeader, "1")
		tc.edit(req)
		w := httptest.NewRecorder()
		m.Recover(w, req, site, "student")
		if w.Code != tc.want || len(w.Result().Cookies()) > 0 || len(m.rooms) > 0 {
			t.Fatalf("want %d with no admission, got %v", tc.want, w)
		}
	}
}

func TestProvisionalAndConfirmedLeases(t *testing.T) {
	m, site, advance := setup()
	site.WaitingRoom.MaxConcurrent = 2
	site.WaitingRoom.SessionTTLSec = 300
	w, _ := visit(m, site, "/", "reader")
	first := findCookie(t, w, passName)
	if first.MaxAge != 15 {
		t.Fatal("wrong provisional lifetime", first.MaxAge)
	}
	confirmed := beat(t, m, site, "reader", presenceRequest(first), 204)
	if confirmed.MaxAge != 45 {
		t.Fatal("wrong confirmed lifetime", confirmed.MaxAge)
	}

	advance(1)
	w, _ = visit(m, site, "/auth/logto/callback", "temporary")
	temp := findCookie(t, w, passName)
	w, _ = visit(m, site, "/", "waiting")
	ticket := findCookie(t, w, ticketName)
	advance(14)
	for _, path := range []string{"/", "/api/data", StatusPath} {
		w, _ := visit(m, site, path, "temporary", temp)
		if len(w.Result().Cookies()) != 0 {
			t.Fatal("extended provisional pass", path)
		}
	}
	if s, _ := poll(t, m, site, "waiting", ticket); s.EstimatedWaitSec != 1 || s.Admitted {
		t.Fatal("wrong next vacancy", s)
	}
	occupancyCheck(t, m, site, 2, 1, 1)
	advance(1)
	beat(t, m, site, "temporary", presenceRequest(temp), 409)
	occupancyCheck(t, m, site, 1, 1, 1)
	s, w := poll(t, m, site, "waiting", ticket)
	if !s.Admitted || findCookie(t, w, passName).MaxAge != 15 {
		t.Fatal("promotion must be provisional")
	}
	advance(15)
	occupancyCheck(t, m, site, 1, 1, 0)
	advance(13)
	occupancyCheck(t, m, site, 1, 1, 0)
	advance(1)
	beat(t, m, site, "reader", presenceRequest(confirmed), 409)
	occupancyCheck(t, m, site, 0, 0, 0)
}

func TestVerificationRequiredAfterPolicyChange(t *testing.T) {
	m, site, advance := setup()
	w, _ := visit(m, site, "/", "a")
	pass := findCookie(t, w, passName)
	w, _ = visit(m, site, "/", "b")
	ticket := findCookie(t, w, ticketName)
	site.BotChallenge.Enabled = true
	beat(t, m, site, "a", presenceRequest(pass), 204)
	site.BotChallenge.AlwaysOn = true
	beat(t, m, site, "a", presenceRequest(pass), 409)
	site.BotChallenge.Enabled = false
	site.WaitingRoom.RequireChallenge = new(true)
	beat(t, m, site, "a", presenceRequest(pass), 409)
	advance(10)
	if s, w := poll(t, m, site, "b", ticket); s.Admitted || s.Position != 0 || len(w.Result().Cookies()) != 0 {
		t.Fatal("poll promoted without current verification", s)
	}
	occupancyCheck(t, m, site, 0, 0, 1)
}
