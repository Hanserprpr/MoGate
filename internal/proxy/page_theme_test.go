package proxy

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"mogate/internal/model"
)

func TestVisitorPageThemes(t *testing.T) {
	m, _ := setup(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	block := siteFor(t, origin.URL)
	block.ID, block.Domains = "block", []string{"block.local"}
	maintenance, waiting, pow := block, block, block
	maintenance.ID, maintenance.Domains, maintenance.Mode = "maintenance", []string{"maintenance.local"}, "maintenance"
	maintenance.Maintenance = model.MaintenanceConfig{EstimatedTime: "预计 <30 分钟", AllowIPs: []string{}}
	waiting.ID, waiting.Domains = "waiting", []string{"waiting.local"}
	waiting.WaitingRoom = model.DefaultWaitingRoom()
	waiting.WaitingRoom.Enabled, waiting.WaitingRoom.MaxConcurrent = true, 1
	waiting.WaitingRoom.CustomTitle = "<排队>"
	pow.ID, pow.Domains, pow.Name = "pow", []string{"pow.local"}, "<测试站点>"
	pow.BotChallenge = model.BotChallengeConfig{Enabled: true, AlwaysOn: true, Difficulty: 12, Mode: "pow", TTLSec: 60}
	load(t, m, block, maintenance, waiting, pow)
	if err := m.pipeline.Reload(model.Policy{IPRules: []model.IPRule{{ID: "deny", SiteID: block.ID, IPCIDR: "192.0.2.1", ListType: "blacklist"}}}); err != nil {
		t.Fatal(err)
	}

	get := func(host string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		m.serve(endpoint{port: block.ListenPort}, rec, httptest.NewRequest("GET", "http://"+host+".local/", nil))
		return rec
	}
	if got := get("waiting"); got.Code != 204 {
		t.Fatalf("first visitor: %d", got.Code)
	}
	for _, theme := range []string{"safeline", "linear"} {
		settings := model.Settings{PageTheme: theme, BlockPageTitle: "<拒绝>", BlockPageSubtitle: "A & B"}
		if err := m.SetSettings(settings); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			kind    string
			code    int
			markers []string
		}{
			{"block", 403, []string{"HTTP 403 · ACCESS DENIED", "&lt;拒绝&gt;", "A &amp; B", "Request ID", "block.local"}},
			{"maintenance", 503, []string{"HTTP 503 · MAINTENANCE", "预计 &lt;30 分钟", "<aside>"}},
			{"waiting", 200, []string{"WAITING ROOM", "&lt;排队&gt;", "前方还有", "预计等待", "/__mogate_wr/status", "setTimeout(poll,2000)", "location.reload()"}},
			{"pow", 429, []string{"SHA-256 12-BIT", "&lt;测试站点&gt;", "crypto.subtle.digest", "/__mogate_pow/verify", "location.reload()", `id="work"`}},
		} {
			t.Run(theme+"/"+tc.kind, func(t *testing.T) {
				rec := get(tc.kind)
				body, h := rec.Body.String(), rec.Header()
				if rec.Code != tc.code || h.Get("Cache-Control") != "no-store" || strings.Contains(body, "ZgotmplZ") || strings.Contains(body, "{{.") {
					t.Fatalf("invalid page: HTTP %d %v", rec.Code, h)
				}
				for _, s := range append(tc.markers, `<body class="`+theme+" "+tc.kind+`">`, "<svg", "prefers-color-scheme: dark", "#08090d", "radial-gradient") {
					if !strings.Contains(body, s) {
						t.Errorf("missing %q", s)
					}
				}
				if tc.kind == "maintenance" && (h.Get("Retry-After") != "300" || h.Get("X-MoGate-Mode") != "maintenance") {
					t.Fatal(h)
				}
				if tc.kind == "block" || tc.kind == "pow" {
					if id := h.Get("X-MoGate-Event-ID"); id == "" || !strings.Contains(body, id) {
						t.Fatal("event ID missing")
					}
				}
				if tc.kind == "pow" || tc.kind == "waiting" {
					nonce := regexp.MustCompile(`script-src 'nonce-([^']+)'`).FindStringSubmatch(h.Get("Content-Security-Policy"))
					if len(nonce) != 2 || !strings.Contains(h.Get("Content-Security-Policy"), "style-src 'nonce-"+nonce[1]+"'") ||
						!strings.Contains(body, `<style nonce="`+nonce[1]+`">`) || !strings.Contains(body, `<script nonce="`+nonce[1]+`">`) || strings.Contains(body, " style=") {
						t.Fatal("CSP nonce mismatch or inline style")
					}
				} else if strings.Contains(body, "<script") {
					t.Fatal("unexpected script")
				}
			})
		}
		settings.BlockPageHTML = "<b>{{title}}</b>{{subtitle}} {{request_id}}"
		if err := m.SetSettings(settings); err != nil {
			t.Fatal(err)
		}
		got := get("block")
		if got.Body.String() != "<b>&lt;拒绝&gt;</b>A &amp; B "+got.Header().Get("X-MoGate-Event-ID") {
			t.Fatal("custom block page changed")
		}
	}
}
