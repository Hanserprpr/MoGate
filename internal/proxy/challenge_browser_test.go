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

	"mogate/internal/engine/challenge"
	"mogate/internal/model"
)

func TestChallengeBrowser(t *testing.T) {
	if os.Getenv("MOGATE_PLAYWRIGHT") == "" {
		t.Skip("optional browser test requires MOGATE_PLAYWRIGHT")
	}
	for _, mode := range []string{"pow", "captcha"} {
		t.Run(mode, func(t *testing.T) {
			m, sink := setup(t)
			sink.events = make(chan model.AttackEvent, 64)
			var pages, posts, notifications, limits atomic.Int32
			site := siteFor(t, localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/":
					pages.Add(1)
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src data:; object-src 'none'")
					if mode == "pow" {
						w.Header().Set("Cache-Control", "no-cache, no-store")
						w.Header().Set("Content-Security-Policy", "base-uri 'self'; object-src 'none'; script-src 'nonce-DiscourseTest12345' 'strict-dynamic' 'wasm-unsafe-eval'; worker-src 'self' blob:; manifest-src 'self'")
					}
					io.WriteString(w, `<!doctype html><html><head><meta name="viewport" content="width=device-width, initial-scale=1"><link rel="icon" href="data:,"><script nonce="DiscourseTest12345" src="/init.js"></script></head><body><textarea></textarea></body></html>`)
				case "/init.js":
					w.Header().Set("Content-Type", "text/javascript")
					io.WriteString(w, "window.earlyFetch = fetch; window.EarlyXHR = XMLHttpRequest;")
				case "/notifications":
					notifications.Add(1)
					w.Header().Set("Content-Type", "application/json")
					io.WriteString(w, `{"ok":true}`)
				case "/api/save":
					posts.Add(1)
					body, _ := io.ReadAll(r.Body)
					if r.Method != "POST" || string(body) != "draft" || r.Header.Get("X-Test") != "kept" || r.URL.RawQuery != "id=1" {
						t.Errorf("bad replay: %s %s %s", r.Method, r.URL, body)
					}
					io.WriteString(w, "saved")
				case "/redirect":
					http.Redirect(w, r, "/api/save?id=1", http.StatusSeeOther)
				case "/limit":
					limits.Add(1)
					w.Header().Set(challenge.TicketHeader, "123.GET.fake.ticket")
					w.WriteHeader(429)
				default:
					t.Errorf("unexpected origin request %s", r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			site.Domains = []string{"127.0.0.1"}
			site.Engines.CC = true
			site.BotChallenge = model.BotChallengeConfig{Mode: mode, Difficulty: 12, TTLSec: 600}
			if err := m.pipeline.Reload(model.Policy{CC: model.CCConfig{Enabled: true}, CCRules: []model.CCRule{{ID: "cc", Enabled: true, PathPattern: "/notifications", Action: "challenge", WindowSeconds: 60, MaxRequests: 1, BanSeconds: 300}}, CustomRules: []model.CustomRule{{ID: "save", Enabled: true, Logic: "AND", Action: "challenge", Conditions: []model.Condition{{Field: "uri", Operator: "prefix", Value: "/api/"}}}}}); err != nil {
				t.Fatal(err)
			}
			load(t, m, site)
			ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, "node", "testdata/challenge.cjs", fmt.Sprintf("http://127.0.0.1:%d/", site.ListenPort), mode).CombinedOutput()
			if err != nil {
				t.Fatalf("%v %s", err, out)
			}
			wantPosts, wantNotifications := int32(0), int32(1)
			if mode == "pow" {
				wantPosts, wantNotifications = 2, 2
			}
			if pages.Load() != 1 || posts.Load() != wantPosts || notifications.Load() != wantNotifications || limits.Load() != 1 {
				t.Fatalf("pages=%d saves=%d notifications=%d limits=%d", pages.Load(), posts.Load(), notifications.Load(), limits.Load())
			}
		})
	}
}
