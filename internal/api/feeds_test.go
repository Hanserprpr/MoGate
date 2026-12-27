package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLiveFeedSubscription(t *testing.T) {
	f := setup(t)
	var broken atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if broken.Load() {
			http.Error(w, "bad gateway", 502)
			return
		}
		fmt.Fprintln(w, "# Sample\n\n127.0.0.1 # test\n2001:db8::/48")
	}))
	defer server.Close()
	f.call("POST", "/rules/feeds", `{"name":"invalid","url":"file:///a"}`, 400)
	feed := f.call("POST", "/rules/feeds", fmt.Sprintf(`{"name":"test","url":%q}`, server.URL), 200)
	if feed["interval_hours"] != float64(6) {
		t.Fatal(feed)
	}
	path := "/rules/feeds/" + feed["id"].(string)
	// Production downloads share the virtual patch transport, which blocks
	// private destinations. Only allow loopback in this test.
	f.call("POST", path+"/sync", "", 502)
	f.s.patchClient = server.Client()
	updated := f.call("POST", path+"/sync", "", 200)
	if updated["entry_count"] != float64(2) || updated["last_sync"] == "" {
		t.Fatal(updated)
	}
	f.probe("/feed", 403)
	if err := f.s.Reload(); err != nil {
		t.Fatal(err)
	}
	f.probe("/feed", 403)
	broken.Store(true)
	f.call("POST", path+"/sync", "", 502)
	f.probe("/feed", 403)
	all := f.call("GET", "/rules/feeds", "", 200)["items"].([]any)
	v := all[0].(map[string]any)
	if v["last_error"] == "" || v["entry_count"] != float64(2) || v["entries"] != nil {
		t.Fatal(v)
	}
	list, err := f.s.Store.Feeds(false)
	if err != nil || due(list[0], time.Now()) || !due(list[0], time.Now().Add(7*time.Hour)) {
		t.Fatal(list, err)
	}
	f.call("PUT", path, `{"enabled":false}`, 200)
	f.probe("/feed", 200)
	f.call("PUT", path, `{"enabled":true}`, 200)
	f.probe("/feed", 403)
	f.call("DELETE", path, "", 200)
	f.probe("/feed", 200)
}

func TestLiveRESTAndExternalDTD(t *testing.T) {
	f := setup(t)
	for _, level := range []int{1, 2} {
		f.call("PUT", "/rules/coraza/settings", fmt.Sprintf(`{"enabled":true,"paranoia_level":%d,"anomaly_threshold":5}`, level), 200)
		for _, tc := range []struct {
			method, path, typ, body string
			status                  int
		}{
			{"PUT", "/api/users/42", "application/json", `{"name":"陈小明"}`, 200},
			{"PATCH", "/api/orders/42", "application/json", `{"status":"shipped"}`, 200},
			{"DELETE", "/api/cart/3", "", "", 200},
			{"POST", "/xml", "application/xml", `<!DOCTYPE test SYSTEM "https://example.invalid/test.dtd"><test/>`, 403},
		} {
			r, err := http.NewRequest(tc.method, f.url+tc.path, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if tc.typ != "" {
				r.Header.Set("Content-Type", tc.typ)
			}
			r.Header.Set("Accept", "*/*")
			r.Header.Set("User-Agent", "Browser")
			resp, err := http.DefaultClient.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != tc.status {
				t.Errorf("PL%d %s %s got %d, want %d", level, tc.method, tc.path, resp.StatusCode, tc.status)
			}
		}
	}
}
