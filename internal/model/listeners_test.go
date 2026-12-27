package model

import "testing"

func TestListenerBindingScopes(t *testing.T) {
	web := Site{Name: "site", Domains: []string{"app.local"}, NodeID: "edge", ListenPort: 443, TLSEnabled: true, HTTP3Enabled: true, Web: &WebConfig{RedirectPort: 80}}
	tcp := &StreamConfig{Protocol: "tcp"}
	udp := &StreamConfig{Protocol: "udp"}
	for _, tc := range []struct {
		next Site
		want bool
	}{
		{Site{NodeID: "*", ListenPort: 80, Domains: []string{"APP.local."}}, true},
		{Site{NodeID: "other", ListenPort: 80, Domains: []string{"app.local"}}, false},
		{Site{NodeID: "edge", ListenPort: 80, Domains: []string{"other.local"}}, false},
		{Site{NodeID: "*", ListenPort: 443, Domains: []string{"other.local"}}, true},
		{Site{NodeID: "edge", ListenPort: 443, Domains: []string{"other.local"}, TLSEnabled: true, HTTP3Enabled: true}, false},
		{Site{NodeID: "edge", ListenPort: 443, Stream: udp}, true},
		{Site{NodeID: "*", ListenPort: 443, Stream: tcp}, true},
		{Site{NodeID: "edge", ListenPort: 80, Stream: tcp}, true},
		{Site{NodeID: "edge", ListenPort: 80, Stream: udp}, false},
		{Site{ListenPort: 443, Stream: tcp}, false},
	} {
		for _, pair := range [][2]Site{{web, tc.next}, {tc.next, web}} {
			var reg ListenerSet
			reg.Add(pair[0])
			if got := reg.Conflict(pair[1]); (got != "") != tc.want {
				t.Errorf("%+v, %+v: %q", pair[0], pair[1], got)
			}
		}
	}
	var reg ListenerSet
	reg.Add(Site{ListenPort: 99, Stream: tcp})
	if reg.Conflict(Site{NodeID: "local", ListenPort: 99, Stream: udp}) != "" || reg.Conflict(Site{NodeID: "local", ListenPort: 99, Stream: tcp}) == "" {
		t.Fatal("unexpected local address collision")
	}
}
