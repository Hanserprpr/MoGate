package feeds

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFeedLimits(t *testing.T) {
	for _, invalid := range []string{"garbage", "10.0.0.1/45", strings.Repeat("127.0.0.1\n", MaxEntries+1), "#" + strings.Repeat(" ", maxBytes)} {
		if _, err := parse(strings.NewReader(invalid)); err == nil {
			t.Fatalf("accepted invalid feed of size %d", len(invalid))
		}
	}
	if _, err := Rules([]Feed{{Entries: make([]string, MaxEntries)}, {Entries: []string{"192.0.2.1"}}}); err == nil {
		t.Fatal("exceeded total cap")
	}
	v := Feed{Config: Config{Name: "source", Enabled: true}, Entries: []string{"::1", "10.0.0.0/8"}}
	if rules, err := Rules([]Feed{v}); err != nil || len(rules) != 2 || rules[0].Source != "feed:source" || rules[1].ListType != "blacklist" {
		t.Fatal(rules, err)
	}
}

func TestFeedRefusesRedirects(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			t.Error("followed redirect")
		}
		http.Redirect(w, r, "/private", 302)
	}))
	defer up.Close()
	if _, err := Fetch(t.Context(), up.Client().Transport, up.URL); err == nil {
		t.Fatal("accepted redirect")
	}
}
