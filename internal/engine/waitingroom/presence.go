package waitingroom

import (
	"net/http"
	"net/url"
	"strings"

	"mogate/internal/engine/challenge"
	"mogate/internal/model"
)

const presenceWindowSec = 45

func roomEnabled(site model.Site) bool {
	return site.Enabled && site.WaitingRoom.Enabled && site.Mode != "bypass"
}

// Polls and heartbeats skip the regular request pipeline. They must still
// honor both site-wide verification and the independent admission setting.
func RequiresChallenge(site model.Site) bool {
	required := site.WaitingRoom.RequireChallenge
	return roomEnabled(site) && site.Mode == "protect" &&
		(site.BotChallenge.SiteWide() || required != nil && *required)
}

const RecoveryHeader = "X-MoGate-Recover"

// Heartbeat only renews a valid existing pass. Joining the queue requires
// a separate, explicit request that has passed the proxy's request checks.
func (m *Manager) Heartbeat(w http.ResponseWriter, req *http.Request, site model.Site, ip string) {
	if !validatePresence(w, req, site) {
		return
	}
	if (RequiresChallenge(site) && !challenge.Passed(req, site, ip)) || !m.touch(w, req, site, ip) {
		w.WriteHeader(http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Recover uses ordinary admission, including FIFO reservations. It never
// forwards a navigation or a business request, even when a slot is available.
func (m *Manager) Recover(w http.ResponseWriter, req *http.Request, site model.Site, ip string) {
	if !validatePresence(w, req, site) {
		return
	}
	if v := req.Header.Values(RecoveryHeader); len(v) != 1 || v[0] != "1" || req.ContentLength != 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	s := m.visit(w, req, site.ID, ip, defaults(site.WaitingRoom), false)
	switch {
	case s.Admitted:
		w.WriteHeader(http.StatusNoContent)
	case s.Position > 0:
		w.WriteHeader(http.StatusAccepted)
	default:
		w.Header().Set("Retry-After", "15")
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}

func validatePresence(w http.ResponseWriter, req *http.Request, site model.Site) bool {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	switch {
	case req.Method != http.MethodPost:
		w.Header().Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
	case !roomEnabled(site):
		w.WriteHeader(http.StatusGone)
	case !sameOriginHeartbeat(req):
		w.WriteHeader(http.StatusForbidden)
	default:
		return true
	}
	return false
}

func sameOriginHeartbeat(req *http.Request) bool {
	values := req.Header.Values("X-MoGate-Presence")
	if len(values) != 1 || values[0] != "1" {
		return false
	}
	fetch := req.Header.Values("Sec-Fetch-Site")
	if len(fetch) > 1 || len(fetch) == 1 && fetch[0] != "same-origin" {
		return false
	}
	origins := req.Header.Values("Origin")
	if len(origins) == 0 {
		return len(fetch) == 1
	}
	if len(origins) != 1 || req.Host == "" {
		return false
	}
	u, err := url.Parse(origins[0])
	if err != nil || u.Hostname() == "" || u.User != nil || u.Path != "" || strings.ContainsAny(origins[0], "?#") {
		return false
	}
	port := ":80"
	if u.Scheme == "https" {
		// A CDN may terminate TLS before forwarding to our HTTP listener.
		// Compare the original authority without trusting forwarded headers.
		port = ":443"
	} else if u.Scheme != "http" || req.TLS != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSuffix(u.Host, port), strings.TrimSuffix(req.Host, port))
}

func (m *Manager) touch(w http.ResponseWriter, req *http.Request, site model.Site, ip string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r := m.rooms[site.ID]
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer m.unlockRoom(r, r.counts())
	now := m.now()
	r.prune(now, defaults(site.WaitingRoom))
	id, valid := r.read(req, passName, site.ID, ip, now)
	e := r.active[id]
	if !valid || e == nil {
		return false
	}
	s := e.Value.(*session)
	if !s.confirmed {
		r.pending.Remove(e)
		s.confirmed = true
		r.active[id] = r.online.PushBack(s)
	} else {
		r.online.MoveToBack(e)
	}
	s.expires = deadline(now, r.sessionTTL)
	r.set(w, req, passName, site.ID, ip, id, now, r.sessionTTL)
	return true
}

func documentNavigation(req *http.Request) bool {
	if req.Method != http.MethodGet || req.Header.Get("X-Requested-With") != "" ||
		req.Header.Get("Purpose") != "" || req.Header.Get("Sec-Purpose") != "" {
		return false
	}
	if mode := req.Header.Get("Sec-Fetch-Mode"); mode != "" && mode != "navigate" {
		return false
	}
	switch req.Header.Get("Sec-Fetch-Dest") {
	case "document":
		return true
	case "":
		// Browsers without Fetch Metadata still send an explicit HTML Accept.
		for item := range strings.SplitSeq(req.Header.Get("Accept"), ",") {
			media, _, _ := strings.Cut(item, ";")
			if strings.EqualFold(strings.TrimSpace(media), "text/html") {
				return true
			}
		}
	}
	return false
}
