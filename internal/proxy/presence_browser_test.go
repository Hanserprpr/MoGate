package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"

	"mogate/internal/model"
)

// Set MOGATE_PLAYWRIGHT to an installed playwright-core module path to
// exercise the real proxy, cookie jar and embedded script in Chromium.
func TestPresenceRecoveryBrowser(t *testing.T) {
	if os.Getenv("MOGATE_PLAYWRIGHT") == "" {
		t.Skip("optional browser test requires MOGATE_PLAYWRIGHT")
	}
	m, _ := setup(t)
	var pages atomic.Int32
	site := admittedSite(t, localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/quiz" {
			t.Errorf("unexpected application request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(400)
			return
		}
		pages.Add(1)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, `<!DOCTYPE html><html><head><link rel="icon" href="data:,"></head><body>
<form method="post" action="/submit"><input type="checkbox"><textarea></textarea></form>
</body></html>`)
	}))
	site.Domains = []string{"127.0.0.1"}
	site.WaitingRoom.MaxConcurrent = 1
	site.WaitingRoom.SessionTTLSec = 6
	site.DynamicEncrypt = model.DefaultDynamicEncrypt()
	site.DynamicEncrypt.Enabled = true
	load(t, m, site)
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "testdata/recover.cjs", fmt.Sprintf("http://127.0.0.1:%d/quiz", site.ListenPort))
	out, err := cmd.CombinedOutput()
	t.Log(string(out))
	if err != nil {
		t.Fatal(err)
	}
	stats := m.WaitingRoomStats(site)
	if pages.Load() != 2 || stats.ActiveUsers != 1 || *stats.OnlineUsers != 1 || stats.QueuedUsers != 0 || stats.Promoted != 1 {
		t.Fatalf("pages=%d stats=%+v", pages.Load(), stats)
	}
}
