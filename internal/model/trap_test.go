package model

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestTrapConfig(t *testing.T) {
	old := TrapConfig{}.Normalized()
	if old.Mode != "off" || old.Active() || !slices.Equal(old.Paths, defaultTrapPaths) || old.Validate() != nil {
		t.Fatal(old)
	}
	old.Paths[0] = "/changed"
	if defaultTrapPaths[0] == "/changed" {
		t.Fatal("normalized config shares the defaults")
	}
	got := TrapConfig{Mode: "block", Paths: []string{" /WP-Login.php", "/wp-login.php", "//pma//", "/a/../b"}}.Normalized()
	if !slices.Equal(got.Paths, []string{"/wp-login.php", "/pma/", "/b"}) || got.Validate() != nil {
		t.Fatal(got)
	}
	if got := (TrapConfig{Paths: []string{}}).Normalized(); got.Paths == nil || len(got.Paths) != 0 {
		t.Fatal("an explicit empty list must not restore the defaults")
	}
	for _, c := range []TrapConfig{
		{Mode: "on"}, {Mode: "block"}, {Mode: "observe", Paths: []string{}}, {Mode: "off", Paths: make([]string, 101)},
	} {
		if c.Validate() == nil {
			t.Error("accepted", c.Mode, len(c.Paths))
		}
	}
	for _, p := range []string{"", "/", "//", "/./", "wp-login.php", "/a?b=1", "/a*", "/a b", "/%2e", "/x#y", `/a\b`, "/" + strings.Repeat("a", 200),
		"/robots.txt", "/Robots.txt/", "/favicon.ico", "/sitemap.xml", "/.well-known/", "/.well-known/acme-challenge/x", "/__mogate_auth/", "/x/../robots.txt"} {
		if (TrapConfig{Mode: "block", Paths: []string{p}}).Validate() == nil {
			t.Errorf("accepted %q", p)
		}
	}
}

// New sites are drafted in the console before the server sees them.
func TestConsoleTrapDefaults(t *testing.T) {
	src, err := os.ReadFile("../../web/src/lib/site.ts")
	if err != nil {
		t.Fatal(err)
	}
	_, list, _ := strings.Cut(string(src), "DEFAULT_TRAP_PATHS = [")
	list, _, _ = strings.Cut(list, "\n]")
	var got []string
	for _, m := range regexp.MustCompile(`'([^']+)'`).FindAllStringSubmatch(list, -1) {
		got = append(got, m[1])
	}
	if !slices.Equal(got, defaultTrapPaths) {
		t.Fatalf("console list differs: %q", got)
	}
}
