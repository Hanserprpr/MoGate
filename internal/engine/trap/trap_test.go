package trap

import (
	"net/http/httptest"
	"testing"

	"mogate/internal/model"
)

func TestMatch(t *testing.T) {
	site := model.Site{Traps: model.DefaultTraps()}
	detect := func(target string) model.Verdict {
		return Detector{}.Detect(site, httptest.NewRequest("GET", target, nil), "", nil)
	}
	if detect("/wp-login.php").Action != "" {
		t.Fatal("enabled by default")
	}
	site.Traps.Mode = "block"
	for target, want := range map[string]string{
		"/wp-login.php": "/wp-login.php", "/WP-Login.PHP?x=1": "/wp-login.php", "//wp-login.php": "/wp-login.php", "/x/../wp-login.php": "/wp-login.php",
		"/wp%2dlogin.php": "/wp-login.php", "/phpmyadmin": "/phpmyadmin/", "/phpMyAdmin/index.php": "/phpmyadmin/", "/.git/config": "/.git/", "/.env": "/.env",
		"/HNAP1/": "/hnap1",
		// Pages that Discourse, Moodle and self-built sites really serve.
		"/": "", "/wp-login.php5": "", "/wp-login.php/x": "", "/phpmyadmin2/": "", "/.github/": "", "/.gitignore": "", "/blog/wp-login.php": "",
		"/admin": "", "/admin/plugins": "", "/login": "", "/login/index.php": "", "/course/view.php": "", "/lib/ajax/service.php": "", "/pluginfile.php/1/a.pdf": "",
		"/theme/styles.php/boost/1/all": "", "/config.php": "", "/robots.txt": "", "/.well-known/acme-challenge/a": "", "/api/me": "", "/_next/static/a.js": "",
	} {
		v := detect(target)
		if v.MatchedPayload != want || (v.Action == "block") != (want != "") || want != "" && (v.StatusCode != 403 || v.AttackType != Scored) {
			t.Errorf("%s: %+v", target, v)
		}
	}
	site.Traps.Mode = "observe"
	if detect("/.env").Action != "observe" {
		t.Fatal("observe")
	}
	if v := (Detector{}).Detect(site, httptest.NewRequest("GET", "/.env", nil), "", func(id string) bool { return id == RuleID }); v.Action != "" {
		t.Fatal("exception ignored")
	}
}

func TestUnscoredSources(t *testing.T) {
	site := model.Site{Traps: model.DefaultTraps()}
	site.Traps.Mode = "block"
	for _, tc := range []struct{ name, value, want string }{
		{"", "", Scored},
		{"Sec-Fetch-Site", "none", Scored},
		{"Sec-Fetch-Site", "cross-site", Unscored},
		{"Sec-Fetch-Site", "same-site", Unscored},
		{"Sec-Fetch-Site", "same-origin", Unscored}, // An image in a forum post.
		{"Referer", "http://forum.example/t/1", Unscored},
		{"Origin", "null", Unscored},
		{"Accept", "image/avif,image/webp,*/*;q=0.8", Unscored},
		{"Accept", "text/html,*/*", Scored},
		{"User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", Unscored},
		{"User-Agent", "Mozilla/5.0 (compatible; Baiduspider/2.0)", Unscored},
		{"User-Agent", "OAI-SearchBot/1.0", Unscored},
		{"User-Agent", "Mozilla/5.0 Chrome/140.0 Safari/537.36", Scored},
		{"User-Agent", "zgrab/0.x", Scored},
	} {
		r := httptest.NewRequest("GET", "/wp-login.php", nil)
		if tc.name != "" {
			r.Header.Set(tc.name, tc.value)
		}
		if v := (Detector{}).Detect(site, r, "", nil); v.Action != "block" || v.AttackType != tc.want {
			t.Errorf("%s=%s: %+v", tc.name, tc.value, v)
		}
	}
}

func BenchmarkMiss(b *testing.B) {
	site := model.Site{Traps: model.DefaultTraps()}
	site.Traps.Mode = "block"
	r := httptest.NewRequest("GET", "/api/courses/42/chapters", nil)
	b.ReportAllocs()
	for b.Loop() {
		if (Detector{}).Detect(site, r, "", nil).Action != "" {
			b.Fatal("matched")
		}
	}
}
