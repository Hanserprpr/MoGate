package waitingroom

import (
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
)

func TestVacanciesWithAbsentHead(t *testing.T) {
	m, site, advance := setup()
	site.WaitingRoom.MaxConcurrent = 100
	site.WaitingRoom.SessionTTLSec = 300
	site.WaitingRoom.QueueTimeoutSec = 120
	for i := range 91 {
		visit(m, site, "/", strconv.Itoa(i))
	}
	advance(10)
	var passes []*http.Cookie
	for i := range 9 {
		w, _ := visit(m, site, "/", "keep"+strconv.Itoa(i))
		passes = append(passes, findCookie(t, w, passName))
	}
	var tickets []*http.Cookie
	for i := range 5 {
		w, _ := visit(m, site, "/", "q"+strconv.Itoa(i))
		tickets = append(tickets, findCookie(t, w, ticketName))
	}
	occupancyCheck(t, m, site, 100, 0, 5)
	advance(5)
	for i := range 2 {
		beat(t, m, site, "keep"+strconv.Itoa(i), presenceRequest(passes[i]), 204)
	}
	occupancyCheck(t, m, site, 9, 2, 5)
	for _, i := range []int{1, 4, 2, 3} {
		ip := "q" + strconv.Itoa(i)
		s, w := poll(t, m, site, ip, tickets[i])
		if !s.Admitted || findCookie(t, w, ticketName).MaxAge != -1 {
			t.Fatalf("ticket %d blocked: %+v", i, s)
		}
		if again, _ := poll(t, m, site, ip, tickets[i]); again.Admitted || again.Position != 0 {
			t.Fatal("ticket replayed")
		}
	}
	if _, queued := visit(m, site, "/", "new"); queued {
		t.Fatal("spare capacity unused")
	}
	occupancyCheck(t, m, site, 14, 2, 1)
	if s := m.Stats(site); s.Promoted != 4 || s.AvgWaitSec != 5 {
		t.Fatalf("incorrect wait stats: %+v", s)
	}
	if s, _ := poll(t, m, site, "q0", tickets[0]); !s.Admitted {
		t.Fatal("head lost its reserved slot")
	}
}

func TestContendedVacancySkipsIdleTickets(t *testing.T) {
	m, site, advance := setup()
	site.WaitingRoom.SessionTTLSec = 30
	first, _ := visit(m, site, "/", "active")
	beat(t, m, site, "active", presenceRequest(findCookie(t, first, passName)), 204)
	w, _ := visit(m, site, "/", "gone")
	gone := findCookie(t, w, ticketName)
	w, _ = visit(m, site, "/", "live")
	live := findCookie(t, w, ticketName)
	w, _ = visit(m, site, "/", "also-gone")
	lost := findCookie(t, w, ticketName)
	advance(28)
	if s, _ := poll(t, m, site, "live", live); s.Position != 2 || s.Admitted {
		t.Fatalf("before vacancy: %+v", s)
	}
	advance(2)
	w, queued := visit(m, site, "/", "new")
	if !queued {
		t.Fatal("new arrival took a live visitor's place")
	}
	newTicket := findCookie(t, w, ticketName)
	if s, _ := poll(t, m, site, "new", newTicket); s.Position != 2 || s.Admitted {
		t.Fatalf("incorrect rank: %+v", s)
	}
	for ip, c := range map[string]*http.Cookie{"gone": gone, "also-gone": lost} {
		if s, _ := poll(t, m, site, ip, c); s.Position != 0 || s.Admitted {
			t.Fatalf("stale ticket: %+v", s)
		}
	}
	if s, _ := poll(t, m, site, "live", live); !s.Admitted {
		t.Fatalf("idle head blocked live ticket: %+v", s)
	}
	occupancyCheck(t, m, site, 1, 0, 1)
	advance(30)
	if s, _ := poll(t, m, site, "new", newTicket); !s.Admitted {
		t.Fatalf("waiting ticket lost: %+v", s)
	}
}

func TestConcurrentVacancyWindow(t *testing.T) {
	m, site, advance := setup()
	const slots = 8
	site.WaitingRoom.MaxConcurrent = slots
	for i := range slots {
		visit(m, site, "/", "pass"+strconv.Itoa(i))
	}
	var tickets []*http.Cookie
	for i := range 2 * slots {
		w, _ := visit(m, site, "/", strconv.Itoa(i))
		tickets = append(tickets, findCookie(t, w, ticketName))
	}
	advance(10)
	var admitted atomic.Int32
	var wg sync.WaitGroup
	// The oldest ticket does not poll. Nobody may consume its last slot.
	for i := 1; i < len(tickets); i++ {
		for range 4 {
			wg.Go(func() {
				s, _ := poll(t, m, site, strconv.Itoa(i), tickets[i])
				if s.Admitted {
					if i >= slots {
						t.Errorf("ticket %d jumped queue", i)
					}
					admitted.Add(1)
				}
			})
		}
	}
	wg.Wait()
	if admitted.Load() != slots-1 {
		t.Fatalf("admitted %d", admitted.Load())
	}
	occupancyCheck(t, m, site, slots-1, 0, slots+1)
	if s, _ := poll(t, m, site, "8", tickets[8]); s.Position != 2 || s.Admitted {
		t.Fatalf("wrong rank: %+v", s)
	}
	if s, _ := poll(t, m, site, "0", tickets[0]); !s.Admitted {
		t.Fatal("head lost reserved slot")
	}
	occupancyCheck(t, m, site, slots, 0, slots)
}

func TestWaitingPollClaimsLastSlotAfterGrace(t *testing.T) {
	m, site, advance := setup()
	visit(m, site, "/", "active")
	w, _ := visit(m, site, "/", "gone")
	gone := findCookie(t, w, ticketName)
	w, _ = visit(m, site, "/", "waiting")
	waiting := findCookie(t, w, ticketName)
	advance(19)
	if s, _ := poll(t, m, site, "waiting", waiting); s.Position != 2 || s.Admitted {
		t.Fatalf("lost grace: %+v", s)
	}
	advance(1)
	if s, _ := poll(t, m, site, "waiting", waiting); !s.Admitted {
		t.Fatalf("lost vacancy: %+v", s)
	}
	if s, _ := poll(t, m, site, "gone", gone); s.Admitted || s.Position != 0 {
		t.Fatalf("reclaimed ticket reused: %+v", s)
	}
	stats := m.Stats(site)
	if stats.ActiveUsers != 1 || stats.QueuedUsers != 0 || stats.Promoted != 1 || stats.AvgWaitSec != 20 {
		t.Fatalf("bad promotion stats: %+v", stats)
	}
}

// Reproduce a full room with only a few confirmed foreground sessions.
// The remaining reservations must expire together without displacing readers.
func TestFullRoomOnlyConfirmedStay(t *testing.T) {
	m, site, advance := setup()
	site.WaitingRoom.MaxConcurrent = 100
	site.WaitingRoom.SessionTTLSec = 300
	site.WaitingRoom.QueueTimeoutSec = 120
	for i := range 100 {
		ip := strconv.Itoa(i)
		w, _ := visit(m, site, "/", ip)
		if i < 3 {
			beat(t, m, site, ip, presenceRequest(findCookie(t, w, passName)), 204)
		}
	}
	tickets := make([]*http.Cookie, 110)
	for i := range tickets {
		w, _ := visit(m, site, "/", "waiting"+strconv.Itoa(i))
		tickets[i] = findCookie(t, w, ticketName)
	}
	advance(14)
	occupancyCheck(t, m, site, 100, 3, 110)
	advance(1)
	occupancyCheck(t, m, site, 3, 3, 110)
	var wg sync.WaitGroup
	for i, ticket := range tickets {
		wg.Go(func() {
			s, _ := poll(t, m, site, "waiting"+strconv.Itoa(i), ticket)
			if s.Admitted != (i < 97) {
				t.Errorf("unexpected promotion %d: %+v", i, s)
			}
		})
	}
	wg.Wait()
	occupancyCheck(t, m, site, 100, 3, 13)
	advance(15)
	occupancyCheck(t, m, site, 3, 3, 13)
	advance(15)
	occupancyCheck(t, m, site, 0, 0, 13)
}
