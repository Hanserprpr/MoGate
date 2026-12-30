package waitingroom

import (
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"mogate/internal/model"
)

func TestPresenceScript(t *testing.T) {
	site := model.Site{Enabled: true, WaitingRoom: model.DefaultWaitingRoom()}
	site.WaitingRoom.Enabled = true
	get := func(method string, status int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		ServePresenceScript(w, httptest.NewRequest(method, PresenceScriptPath, nil), site)
		if w.Code != status || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") || len(w.Result().Cookies()) != 0 {
			t.Fatalf("%s: %v", method, w)
		}
		return w
	}
	for ttl, want := range map[int]string{0: "15000", 1: "333", 6: "2000", 300: "15000", 2147483647: "15000"} {
		site.WaitingRoom.SessionTTLSec = ttl
		w := get("GET", 200)
		for _, marker := range []string{HeartbeatPath, "const interval = " + want + "\n", "visibilitychange", "X-MoGate-Presence", "pageshow", "pagehide"} {
			if !strings.Contains(w.Body.String(), marker) {
				t.Fatalf("ttl %d: missing %s", ttl, marker)
			}
		}
		h := get("HEAD", 200)
		if h.Body.Len() != 0 || h.Header().Get("Content-Length") != strconv.Itoa(w.Body.Len()) || h.Header().Get("Cross-Origin-Resource-Policy") != "same-origin" {
			t.Fatal(h)
		}
	}
	site.WaitingRoom.QueueTimeoutSec = 1
	if body := get("GET", 200).Body.String(); !strings.Contains(body, "const pollDelay = 333\n") ||
		!strings.Contains(body, RecoveryHeader) || !strings.Contains(body, StatusPath) {
		t.Fatal("missing recovery protocol or poll interval exceeds ticket lifetime")
	}
	get("POST", 405)
	site.Mode = "bypass"
	get("GET", 410)
	site.Mode = "protect"
	site.WaitingRoom.Enabled = false
	get("GET", 410)
}
