package waitingroom

import (
	"net/http/httptest"
	"testing"
)

func TestStaticAssetsDoNotEnterRefreshOrQueue(t *testing.T) {
	m, site, advance := setup()
	for _, method := range []string{"GET", "HEAD"} {
		for _, path := range []string{"/assets/app.0d2a4c68.js?v=2026", "/static/img/icon.png", "/css/main.min.css", "/js/app.mjs", "/fonts/a.woff2", "/_next/static/chunks/main.js", "/_nuxt/icons/logo.webp", "/favicon.ico", "/apple-touch-icon.png"} {
			req := httptest.NewRequest(method, "https://example.test"+path, nil)
			w := httptest.NewRecorder()
			if ProtectedRequest(req, site) || m.Handle(w, req, site, "asset", "") || len(w.Result().Cookies()) != 0 {
				t.Fatal("asset acquired a pass", method, path)
			}
		}
	}
	if len(m.rooms) != 0 {
		t.Fatal("assets created a room")
	}
	w, _ := visit(m, site, "/", "a")
	pass := findCookie(t, w, passName)
	advance(9)
	if w, done := visit(m, site, "/assets/style.css", "a", pass); done || len(w.Result().Cookies()) != 0 {
		t.Fatal("asset renewed old pass")
	}
	if w, done := visit(m, site, "/static/app.js", "b"); done || len(w.Result().Cookies()) != 0 {
		t.Fatal("asset joined queue")
	}
	advance(1)
	occupancyCheck(t, m, site, 0, 0, 0)
}

func TestAmbiguousPathsStayProtected(t *testing.T) {
	_, site, _ := setup()
	for _, path := range []string{"/", "/index.html", "/assets/index.htm", "/api/action.js", "/private/user.jpg", "/assets/api/user.css", "/assets/user.php.png", "/assets/data.py.js", "/assets/admin/avatar.jpg", "/images/.env.png", "/assets/a//x.css", "/static/../x.js", "/static/test%2fapp.js", "/static/%252e%252e/app.css", "/js/app.js;id=x", "/js/app.js?token=secret", "/assets/app.js?v=1&route=action", "/assets/bundle.js.map", "/assets/db.sqlite", "/file.json", "/assets/settings.json"} {
		r := httptest.NewRequest("GET", "https://example.test"+path, nil)
		r.Header.Set("Sec-Fetch-Dest", "image")
		r.Header.Set("Accept", "image/*")
		if !ProtectedRequest(r, site) {
			t.Error("ambiguous request skipped admission", path)
		}
	}
	for _, method := range []string{"PUT", "POST", "DELETE", "OPTIONS"} {
		if !ProtectedRequest(httptest.NewRequest(method, "https://example.test/assets/app.js", nil), site) {
			t.Error(method, "skipped admission")
		}
	}
}

func TestProtectedDocument(t *testing.T) {
	_, site, _ := setup()
	for _, path := range []string{"/", "/docs/", "/docs/index.html", "/sale/item/123"} {
		r := httptest.NewRequest("GET", "https://example.test"+path, nil)
		r.Header.Set("Accept", "text/html,application/xhtml+xml")
		if !ProtectedDocument(r, site) {
			t.Fatal("missing document", path)
		}
		for _, dest := range []string{"iframe", "frame", "empty", "script"} {
			r.Header.Set("Sec-Fetch-Dest", dest)
			if ProtectedDocument(r, site) {
				t.Fatal("not a top-level document", dest)
			}
		}
		r.Header.Set("Sec-Fetch-Dest", "document")
		r.Header.Set("Sec-Fetch-Mode", "navigate")
		if !ProtectedDocument(r, site) {
			t.Fatal("navigation missing")
		}
		r.Header.Set("Sec-Purpose", "prefetch")
		if ProtectedDocument(r, site) {
			t.Fatal("prefetch became a foreground navigation")
		}
	}
	for _, path := range []string{StatusPath, PresenceScriptPath, HeartbeatPath} {
		if ProtectedRequest(httptest.NewRequest("GET", "https://example.test"+path, nil), site) {
			t.Fatal("internal traffic entered queue", path)
		}
	}
	site.WaitingRoom.PathPattern = "/shop"
	r := httptest.NewRequest("GET", "https://example.test/other", nil)
	r.Header.Set("Accept", "text/html")
	if ProtectedDocument(r, site) {
		t.Fatal("document outside protected prefix")
	}
}
