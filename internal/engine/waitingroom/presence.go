package waitingroom

import (
	"container/list"
	"net/http"
	"net/url"
	"strings"
	"time"

	"mogate/internal/model"
)

const presenceWindowSec = 45

func roomEnabled(site model.Site) bool {
	return site.Enabled && site.WaitingRoom.Enabled && site.Mode != "bypass"
}

// Heartbeat only renews a valid existing pass. An expired page must return
// through its original URL; this endpoint never creates a room or joins FIFO.
func (m *Manager) Heartbeat(w http.ResponseWriter, req *http.Request, site model.Site, ip string) {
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
	case !m.touch(w, req, site, ip):
		w.WriteHeader(http.StatusConflict)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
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
	s.visibleUntil = deadline(now, presenceWindowSec)
	if s.online == nil {
		s.online = r.online.PushBack(s)
	} else {
		r.online.MoveToBack(s.online)
	}
	r.renew(w, req, site.ID, ip, e, now)
	return true
}

func (r *room) renew(w http.ResponseWriter, req *http.Request, site, ip string, e *list.Element, now time.Time) {
	s := e.Value.(*session)
	s.expires = deadline(now, r.sessionTTL)
	r.expiry.MoveToBack(e)
	r.set(w, req, passName, site, ip, s.id, now, r.sessionTTL)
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
