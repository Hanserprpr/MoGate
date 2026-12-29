// Package waitingroom limits active browser sessions per site. All decisions
// are made in memory; no per-client goroutine or timer is needed.
package waitingroom

import (
	"container/list"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"mogate/internal/model"
)

const (
	StatusPath = "/__mogate_wr/status"
	passName   = "__mogate_wr_pass"
	ticketName = "__mogate_wr_ticket"
	maxQueued  = 65536 // ~1 MiB of ticket timestamps per saturated site
)

type Manager struct {
	changes chan struct{}
	mu      sync.RWMutex
	rooms   map[string]*room
	now     func() time.Time
}

type room struct {
	mu     sync.Mutex
	key    [32]byte
	active map[uint64]*list.Element
	expiry list.List // sessions in last-activity order
	online list.List // subset of active sessions, ordered by last foreground heartbeat
	// Only the head can leave the FIFO. Signed sequential IDs let us
	// compute positions in constant time without a second map or IPs.
	head                 uint64
	queue                []ticket
	sessionTTL, queueTTL int
	promoted             uint64
	avgWait              float64
}

type session struct {
	id           uint64
	expires      int64
	online       *list.Element
	visibleUntil int64 // nonzero even after the first presence window expires
}

type ticket struct {
	joined, expires int64
}

type status struct {
	Admitted         bool `json:"admitted"`
	Position         int  `json:"position"`
	EstimatedWaitSec int  `json:"estimated_wait_sec"`
	ActiveUsers      int  `json:"active_users"`
	MaxConcurrent    int  `json:"max_concurrent"`
}

func New() *Manager {
	return &Manager{rooms: make(map[string]*room), now: time.Now, changes: make(chan struct{}, 1)}
}

// Changes coalesces occupancy changes. The request path never waits for a
// subscriber, and carries no site identifiers, client data or credentials.
func (m *Manager) Changes() <-chan struct{} { return m.changes }

func (m *Manager) notify() {
	select {
	case m.changes <- struct{}{}:
	default:
	}
}

func (m *Manager) get(id string) *room {
	m.mu.RLock()
	r := m.rooms[id]
	m.mu.RUnlock()
	if r != nil {
		return r
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if r = m.rooms[id]; r == nil {
		r = &room{active: make(map[uint64]*list.Element)}
		rand.Read(r.key[:])
		m.rooms[id] = r
	}
	return r
}

// Clear rotates the signing key along with the state, invalidating all cookies.
func (m *Manager) Clear(siteID string) {
	m.mu.Lock()
	delete(m.rooms, siteID)
	m.mu.Unlock()
	m.notify()
}

func (m *Manager) Retain(sites []model.Site) {
	keep := make(map[string]bool, len(sites))
	for _, site := range sites {
		keep[site.ID] = roomEnabled(site)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for id := range m.rooms {
		if !keep[id] {
			delete(m.rooms, id)
			m.notify()
		}
	}
}

func defaults(c model.WaitingRoomConfig) model.WaitingRoomConfig {
	d := model.DefaultWaitingRoom()
	if c.MaxConcurrent <= 0 {
		c.MaxConcurrent = d.MaxConcurrent
	}
	if c.SessionTTLSec <= 0 {
		c.SessionTTLSec = d.SessionTTLSec
	}
	if c.QueueTimeoutSec <= 0 {
		c.QueueTimeoutSec = d.QueueTimeoutSec
	}
	if c.CustomTitle == "" {
		c.CustomTitle = d.CustomTitle
	}
	if c.CustomSubtitle == "" {
		c.CustomSubtitle = d.CustomSubtitle
	}
	return c
}

func (m *Manager) Stats(site model.Site) model.WaitingRoomStats {
	c := defaults(site.WaitingRoom)
	s := model.WaitingRoomStats{SiteID: site.ID, Enabled: c.Enabled, MaxConcurrent: c.MaxConcurrent, OnlineUsers: new(int)}
	m.mu.RLock()
	r := m.rooms[site.ID]
	m.mu.RUnlock()
	if r != nil {
		r.mu.Lock()
		defer m.unlockRoom(r, r.counts())
		r.prune(m.now(), c)
		s.ActiveUsers, s.QueuedUsers, s.AvgWaitSec = len(r.active), len(r.queue), r.avgWait
		s.Promoted = r.promoted
		*s.OnlineUsers = r.online.Len()
	}
	return s
}

type occupancy struct {
	active, online, queued int
	promoted               uint64
}

func (r *room) counts() occupancy {
	return occupancy{len(r.active), r.online.Len(), len(r.queue), r.promoted}
}

func (m *Manager) unlockRoom(r *room, before occupancy) {
	changed := before != r.counts()
	r.mu.Unlock()
	if changed {
		m.notify()
	}
}

func deadline(now time.Time, ttl int) int64 {
	return now.Add(time.Duration(ttl) * time.Second).UnixNano()
}

func (r *room) pop() {
	r.head++
	r.queue = r.queue[1:]
	if len(r.queue) == 0 {
		r.queue = nil
	}
}

func (r *room) prune(now time.Time, c model.WaitingRoomConfig) {
	// Shortening a TTL on reload must not put a new earlier deadline
	// behind an old later one. Normal requests only inspect the heads.
	if c.SessionTTLSec < r.sessionTTL {
		until := deadline(now, c.SessionTTLSec)
		for _, e := range r.active {
			s := e.Value.(*session)
			s.expires = min(s.expires, until)
		}
	}
	if c.QueueTimeoutSec < r.queueTTL {
		until := deadline(now, c.QueueTimeoutSec)
		for i := range r.queue {
			r.queue[i].expires = min(r.queue[i].expires, until)
		}
	}
	r.sessionTTL, r.queueTTL = c.SessionTTLSec, c.QueueTimeoutSec
	for e := r.expiry.Front(); e != nil; e = r.expiry.Front() {
		s := e.Value.(*session)
		if s.expires > now.UnixNano() && len(r.active) <= c.MaxConcurrent {
			break
		}
		delete(r.active, s.id)
		r.expiry.Remove(e)
		if s.online != nil {
			r.online.Remove(s.online)
		}
	}
	for e := r.online.Front(); e != nil; e = r.online.Front() {
		s := e.Value.(*session)
		if s.visibleUntil > now.UnixNano() {
			break
		}
		r.online.Remove(e)
		s.online = nil
	}
	for len(r.queue) > 0 && r.queue[0].expires <= now.UnixNano() {
		r.pop()
	}
}

func (r *room) mac(name, site, ip string, token []byte) []byte {
	h := hmac.New(sha256.New, r.key[:])
	h.Write([]byte(name + "\x00" + site + "\x00" + ip + "\x00"))
	h.Write(token)
	return h.Sum(nil)
}

func (r *room) read(req *http.Request, name, site, ip string, now time.Time) (uint64, bool) {
	c, err := req.Cookie(name)
	if err != nil || len(c.Value) != 64 {
		return 0, false
	}
	b, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil || len(b) != 48 || !hmac.Equal(b[16:], r.mac(name, site, ip, b[:16])) ||
		int64(binary.BigEndian.Uint64(b[8:])) <= now.UnixNano() {
		return 0, false
	}
	return binary.BigEndian.Uint64(b), true
}

func (r *room) set(w http.ResponseWriter, req *http.Request, name, site, ip string, id uint64, now time.Time, ttl int) {
	c := http.Cookie{Name: name, Path: "/", MaxAge: ttl, HttpOnly: true, Secure: req.TLS != nil, SameSite: http.SameSiteLaxMode}
	if ttl > 0 {
		var b [16]byte
		binary.BigEndian.PutUint64(b[:], id)
		binary.BigEndian.PutUint64(b[8:], uint64(deadline(now, ttl)))
		c.Value = base64.RawURLEncoding.EncodeToString(append(b[:], r.mac(name, site, ip, b[:])...))
	}
	http.SetCookie(w, &c)
}

func (m *Manager) visit(w http.ResponseWriter, req *http.Request, site, ip string, c model.WaitingRoomConfig, poll bool) status {
	r := m.get(site)
	r.mu.Lock()
	defer m.unlockRoom(r, r.counts())
	now := m.now()
	r.prune(now, c)
	s := status{MaxConcurrent: c.MaxConcurrent, ActiveUsers: len(r.active)}
	if id, valid := r.read(req, passName, site, ip, now); valid {
		if e := r.active[id]; e != nil {
			// A tab that already reports visibility cannot stay active via
			// background polling. Preserve dynamic requests for non-JS clients.
			if !poll && (e.Value.(*session).visibleUntil == 0 || documentNavigation(req)) {
				r.renew(w, req, site, ip, e, now)
			}
			s.Admitted = true
			return s
		}
	}
	id, valid := r.read(req, ticketName, site, ip, now)
	queued := valid && id-r.head < uint64(len(r.queue))
	if !queued && poll {
		// Expired or cleared. Let the page rejoin from its original URL.
		// An unauthenticated status request must never reserve a slot.
		return s
	}
	if !queued {
		id = r.head + uint64(len(r.queue))
	}
	if id == r.head && len(r.active) < c.MaxConcurrent {
		if queued {
			wait := float64(now.UnixNano()-r.queue[0].joined) / float64(time.Second)
			r.promoted++
			r.avgWait += (wait - r.avgWait) / float64(r.promoted)
			r.pop()
			r.set(w, req, ticketName, site, ip, 0, now, -1)
		} else {
			r.head++
		}
		r.active[id] = r.expiry.PushBack(&session{id: id, expires: deadline(now, c.SessionTTLSec)})
		r.set(w, req, passName, site, ip, id, now, c.SessionTTLSec)
		s.ActiveUsers++
		s.Admitted = true
		return s
	}
	if !queued {
		if len(r.queue) >= maxQueued {
			return s
		}
		r.queue = append(r.queue, ticket{now.UnixNano(), deadline(now, c.QueueTimeoutSec)})
		r.set(w, req, ticketName, site, ip, id, now, c.QueueTimeoutSec)
	}
	s.Position = int(id-r.head) + 1
	s.EstimatedWaitSec = ((s.Position - 1) / c.MaxConcurrent) * c.SessionTTLSec
	if e := r.expiry.Front(); e != nil && len(r.active) == c.MaxConcurrent {
		s.EstimatedWaitSec += int((e.Value.(*session).expires - now.UnixNano() + int64(time.Second) - 1) / int64(time.Second))
	}
	return s
}

// Plain paths denote prefixes. A '*' also matches across path segments.
func matches(pattern, path string) bool {
	if !strings.Contains(pattern, "*") {
		return strings.HasPrefix(path, pattern)
	}
	first, rest, _ := strings.Cut(pattern, "*")
	if !strings.HasPrefix(path, first) {
		return false
	}
	path = path[len(first):]
	for {
		part, next, more := strings.Cut(rest, "*")
		if !more {
			return strings.HasSuffix(path, part)
		}
		_, tail, ok := strings.Cut(path, part)
		if !ok {
			return false
		}
		path, rest = tail, next
	}
}

// Handle returns true if it wrote the response. Otherwise the caller should
// forward the request, preserving any new or refreshed pass in w.
func (m *Manager) Handle(w http.ResponseWriter, req *http.Request, site model.Site, ip, pageTheme string) bool {
	poll := req.URL.Path == StatusPath
	enabled := roomEnabled(site)
	if !poll && !ProtectedRequest(req, site) {
		return false
	}
	if poll && req.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return true
	}
	c := defaults(site.WaitingRoom)
	s := status{Admitted: true, MaxConcurrent: c.MaxConcurrent}
	if enabled {
		s = m.visit(w, req, site.ID, ip, c, poll)
	}
	if !poll && s.Admitted {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if poll {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(s)
		return true
	}
	render(w, req, c, s, site.Name, pageTheme)
	return true
}

// StripCookies keeps the signed WAF credentials out of origin logs. Preserve
// unrelated cookie values verbatim, including quoted application cookies.
func StripCookies(h http.Header) {
	lines := h.Values("Cookie")
	for _, line := range lines {
		if !strings.Contains(line, "__mogate_wr_") {
			continue
		}
		h.Del("Cookie")
		for _, raw := range lines {
			var keep []string
			for part := range strings.SplitSeq(raw, ";") {
				part = strings.TrimSpace(part)
				name, _, _ := strings.Cut(part, "=")
				if name != passName && name != ticketName && part != "" {
					keep = append(keep, part)
				}
			}
			if len(keep) > 0 {
				h.Add("Cookie", strings.Join(keep, "; "))
			}
		}
		return
	}
}
