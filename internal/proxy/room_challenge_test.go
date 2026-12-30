package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mogate/internal/engine/challenge"
	"mogate/internal/engine/waitingroom"
	"mogate/internal/model"
)

func TestRoomChallengeBeforeAdmission(t *testing.T) {
	for _, mode := range []string{"pow", "captcha"} {
		t.Run(mode, func(t *testing.T) {
			m, _ := setup(t)
			site := admittedSite(t, localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/public" && r.URL.Path != "/robots.txt" && r.URL.Path != "/assets/main.js" {
					t.Error("unverified request reached origin", r.URL.Path)
				}
				w.WriteHeader(204)
			}))
			site.BotChallenge = model.BotChallengeConfig{Enabled: true, Mode: mode, Difficulty: 12, TTLSec: 600}
			site.WaitingRoom.PathPattern = "/auth"
			load(t, m, site)
			fetchPath(t, site, "GET", "/public", 204)
			site.WaitingRoom.PathPattern = "/"
			load(t, m, site)
			for _, p := range []string{"/robots.txt", "/assets/main.js"} {
				fetchPath(t, site, "GET", p, 204)
			}
			h, _ := fetchPath(t, site, "GET", "/auth/logto/callback", 429, "Accept", "text/html")
			if strings.Contains(h.Get("Set-Cookie"), "__mogate_wr_") {
				t.Fatal("challenge allocated room state")
			}
			h, _ = fetchPath(t, site, "POST", waitingroom.HeartbeatPath, 429, "Sec-Fetch-Site", "same-origin", "X-MoGate-Presence", "1", waitingroom.RecoveryHeader, "1")
			if h.Get(challenge.TicketHeader) == "" {
				t.Fatal("no verification prompt for recovery")
			}
			fetchPath(t, site, "POST", waitingroom.HeartbeatPath, 409, "Sec-Fetch-Site", "same-origin", "X-MoGate-Presence", "1")
			if stats := m.WaitingRoomStats(site); stats.ActiveUsers != 0 || *stats.OnlineUsers != 0 || stats.QueuedUsers != 0 {
				t.Fatalf("unverified traffic occupied room: %+v", stats)
			}
		})
	}
}

func TestRoomChallengeBrowser(t *testing.T) {
	if os.Getenv("MOGATE_PLAYWRIGHT") == "" {
		t.Skip("optional browser test requires MOGATE_PLAYWRIGHT")
	}
	m, _ := setup(t)
	var pages atomic.Int32
	site := admittedSite(t, localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/quiz" {
			t.Error("unexpected origin request", r.URL.Path)
		}
		pages.Add(1)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, `<!doctype html><html><head><link rel="icon" href="data:,"></head><body><textarea></textarea></body></html>`)
	}))
	site.Domains = []string{"127.0.0.1"}
	site.BotChallenge = model.BotChallengeConfig{Enabled: true, Mode: "pow", Difficulty: 12, TTLSec: 600}
	site.WaitingRoom.MaxConcurrent = 1
	load(t, m, site)
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "node", "testdata/room_challenge.cjs", fmt.Sprintf("http://127.0.0.1:%d/quiz", site.ListenPort)).CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if stats := m.WaitingRoomStats(site); pages.Load() != 1 || stats.ActiveUsers != 1 || *stats.OnlineUsers != 1 || stats.QueuedUsers != 0 {
		t.Fatalf("pages=%d stats=%+v", pages.Load(), stats)
	}
}
