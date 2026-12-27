package ratelimit

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"mogate/internal/model"
)

func TestBusinessKeys(t *testing.T) {
	for _, kind := range []string{"header", "cookie", "query"} {
		t.Run(kind, func(t *testing.T) {
			l := New()
			defer l.Close()
			rule := model.CCRule{ID: "by-user", Enabled: true, PathPattern: "/orders", MaxRequests: 1, WindowSeconds: 60, Action: "block", KeyType: kind, KeyName: "Session"}
			d, err := Compile(l, []model.CCRule{rule})
			if err != nil {
				t.Fatal(err)
			}
			site := model.Site{ID: "app", Engines: model.Engines{CC: true}}
			check := func(ip, value string, block bool) {
				t.Helper()
				r := httptest.NewRequest("GET", "/orders", nil)
				if value != "" {
					switch kind {
					case "header":
						r.Header.Set("session", value)
					case "cookie":
						r.AddCookie(&http.Cookie{Name: "Session", Value: value})
					case "query":
						r.URL.RawQuery = "Session=" + value
					}
				}
				got := d.Detect(site, r, ip, nil)
				if (got.Action == "block") != block {
					t.Errorf("ip=%s value=%q verdict=%+v", ip, value, got)
				}
			}
			check("ip1", "alice", false)
			check("ip1", "bob", false)
			check("ip1", "alice", true)
			check("ip2", "bob", true)
			check("ip1", "ip1", false)
			check("ip1", "", false)
			check("ip1", "", true)
			check("ip2", "", false)
		})
	}
}

func TestBusinessKeyValidation(t *testing.T) {
	for _, pair := range [][2]string{{"unknown", "name"}, {"header", ""}, {"cookie", "bad;key"}, {"query", " "}, {"header", "bad\nname"}} {
		r := model.CCRule{KeyType: pair[0], KeyName: pair[1], MaxRequests: 1, WindowSeconds: 10, PathPattern: "*", Action: "block"}
		if Validate(r) == nil {
			t.Errorf("accepted invalid key: %+v", pair)
		}
	}
}
