package proxy

import (
	"net/http/httptest"
	"testing"

	"mogate/internal/model"
)

func TestRealIPResolver(t *testing.T) {
	for _, tc := range []struct {
		name, mode, peer string
		trusted, fields  []string
		want             string
	}{
		{"direct default", "", "127.0.0.1:80", nil, []string{"8.8.8.8"}, "127.0.0.1"},
		{"untrusted XFF", "xff", "1.2.3.4:8888", nil, []string{"127.0.0.1"}, "1.2.3.4"},
		{"trusted XFF", "xff", "127.0.0.1:80", nil, []string{"127.0.0.2, 1.1.1.1, ::1"}, "1.1.1.1"},
		{"multi field", "xff", "[::1]:80", nil, []string{"8.8.8.8", "1.2.3.4, bad, 127.0.0.1"}, "1.2.3.4"},
		{"all trusted", "xff", "127.0.0.1:80", nil, []string{"::1"}, "127.0.0.1"},
		{"mapped", "xff", "[::ffff:192.0.2.2]:443", []string{"::ffff:192.0.2.0/120"}, []string{"::ffff:8.8.8.8, 192.0.2.3"}, "8.8.8.8"},
		{"empty trust", "xff", "127.0.0.1", []string{}, []string{"8.8.8.8"}, "127.0.0.1"},
		{"trusted CF", "header", "[::1]:443", nil, []string{" 2001:db8::1 "}, "2001:db8::1"},
		{"untrusted CF", "header", "198.51.100.5:8080", nil, []string{"127.0.0.1"}, "198.51.100.5"},
		{"ambiguous CF", "header", "127.0.0.1", nil, []string{"8.8.8.8", "1.1.1.1"}, "127.0.0.1"},
		{"invalid CF", "header", "127.0.0.1", nil, []string{"8.8.8.8,1.1.1.1"}, "127.0.0.1"},
		{"scoped header", "header", "127.0.0.1", nil, []string{"fe80::1%en0"}, "127.0.0.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolver, err := NewRealIPResolver(model.Settings{RealIPMode: tc.mode, RealIPHeader: "CF-Connecting-IP", TrustedProxies: tc.trusted})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest("GET", "/", nil)
			req.RemoteAddr = tc.peer
			key := "X-Forwarded-For"
			if tc.mode == "header" {
				key = "CF-Connecting-IP"
			}
			for _, val := range tc.fields {
				req.Header.Add(key, val)
			}
			if got := resolver.Resolve(req); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestInvalidRealIPConfig(t *testing.T) {
	for _, s := range []model.Settings{
		{RealIPMode: "bad"}, {RealIPHeader: "X-Header\n"}, {TrustedProxies: []string{"invalid"}}, {TrustedProxies: []string{"::ffff:127.0.0.1/80"}},
	} {
		if _, err := NewRealIPResolver(s); err == nil {
			t.Errorf("accepted %+v", s)
		}
	}
}
