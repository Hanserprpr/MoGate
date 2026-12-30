package engine

import (
	"net/http/httptest"
	"testing"

	"mogate/internal/model"
)

func TestTrapFeedsBans(t *testing.T) {
	p := New()
	defer p.Close()
	if err := p.Reload(model.Policy{
		Coraza: model.CorazaConfig{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5}, Semantic: model.DefaultSemanticConfig(),
	}); err != nil {
		t.Fatal(err)
	}
	site := model.Site{ID: "s", Mode: "protect", SmartBan: true, Traps: model.DefaultTraps(), Engines: model.Engines{Coraza: true, Semantic: true}}
	site.Traps.Mode = "block"
	get := func(ip, target, from string) model.Verdict {
		r := httptest.NewRequest("GET", target, nil)
		r.Header.Set("User-Agent", "Browser")
		r.Header.Set("Accept", "*/*")
		if from != "" {
			r.Header.Set("Sec-Fetch-Site", from)
		}
		return p.Inspect(site, r, ip)
	}
	expect := func(ip, target, from, engine, action string) {
		t.Helper()
		if v := get(ip, target, from); v.Engine != engine || v.Action != action {
			t.Fatalf("%s %s: %+v", ip, target, v)
		}
	}
	// A page that embeds traps cannot get its readers banned.
	for range 20 {
		expect("192.0.2.1", "/wp-login.php", "cross-site", "trap", "block")
	}
	expect("192.0.2.1", "/", "", "", "")
	// One wrong address is never enough on its own.
	expect("192.0.2.2", "/wp-login.php", "", "trap", "block")
	expect("192.0.2.2", "/", "", "", "")
	expect("192.0.2.2", "/xmlrpc.php", "", "trap", "block")
	expect("192.0.2.2", "/", "", "smartban", "block")
	expect("192.0.2.3", "/", "", "", "")

	// Recording neither scores nor hides what later engines would block.
	site.Traps.Mode = "observe"
	for range 5 {
		expect("192.0.2.4", "/wp-login.php", "", "trap", "observe")
	}
	expect("192.0.2.4", "/", "", "", "")
	expect("192.0.2.4", "/.env", "", "coraza", "block")

	// Without smart bans the older Vibe counter still receives deliberate hits.
	site.Traps.Mode, site.SmartBan = "block", false
	site.VibeGuard = model.DefaultVibeGuard()
	site.VibeGuard.Enabled, site.VibeGuard.AdaptiveThreshold = true, 2
	for range 3 {
		expect("192.0.2.5", "/pma/", "same-origin", "trap", "block")
	}
	expect("192.0.2.5", "/", "", "", "")
	expect("192.0.2.5", "/pma/", "", "trap", "block")
	expect("192.0.2.5", "/pma/", "", "trap", "block")
	if v := get("192.0.2.5", "/", ""); v.RuleID != "vibe-adaptive-ban" && v.Engine != "vibeguard" {
		t.Fatal(v)
	}
}
