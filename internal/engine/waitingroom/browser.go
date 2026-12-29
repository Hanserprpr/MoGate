package waitingroom

import (
	_ "embed"
	"net/http"
	"strconv"
	"strings"

	"mogate/internal/model"
)

const (
	PresenceScriptPath = "/__mogate_wr/presence.js"
	HeartbeatPath      = "/__mogate_wr/heartbeat"
)

//go:embed presence.js
var presenceScript string

// ServePresenceScript never creates a pass. No token or visitor information
// is rendered into the response, even for a request with a valid cookie.
func ServePresenceScript(w http.ResponseWriter, r *http.Request, site model.Site) {
	h := w.Header()
	h.Set("Cache-Control", "private, no-store")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !roomEnabled(site) {
		w.WriteHeader(http.StatusGone)
		return
	}
	ttl := defaults(site.WaitingRoom).SessionTTLSec
	interval := min(ttl, presenceWindowSec) * 1000 / 3
	body := strings.NewReplacer("__INTERVAL_MS__", strconv.Itoa(interval), "__ENDPOINT__", HeartbeatPath).Replace(presenceScript)
	h.Set("Content-Type", "text/javascript; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodGet {
		w.Write([]byte(body))
	}
}
