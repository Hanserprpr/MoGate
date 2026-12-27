package nginximport

import (
	"slices"
	"testing"

	"mogate/internal/model"
)

func TestImportListenAddresses(t *testing.T) {
	plan, err := ParseConfig(`
		server { listen [2001:db8::10]:80; listen 192.0.2.10:80; server_name a.test; return 308 https://$host$request_uri; }
		server { listen 192.0.2.10:443 ssl; listen [2001:db8:0:0::10]:443 ssl; server_name a.test; proxy_pass http://production; }
		server { listen 192.0.2.20:80; server_name a.test; return 301 https://$host$request_uri; }
		server { listen 192.0.2.20:443 ssl; server_name a.test; proxy_pass http://staging; }
		server { listen [::1]:80; server_name a.test; return 302 https://$host$request_uri; }`, ParseOptions{})
	if err != nil || len(plan.Candidates) != 3 {
		t.Fatal(err, plan)
	}
	var bindings model.ListenerSet
	for i, c := range plan.Candidates {
		if !c.Recommended || c.RedirectMerged != (i < 2) {
			t.Fatal(c)
		}
		want := [][]string{{"192.0.2.10", "2001:db8::10"}, {"192.0.2.20"}, {"::1"}}[i]
		if !slices.Equal(c.Site.ListenAddresses, want) {
			t.Fatal(c.Site.ListenAddresses)
		}
		if i < 2 && (c.Site.Web.RedirectPort != 80 || c.Site.Web.RedirectCode != []int{308, 301}[i]) {
			t.Fatal("redirect crossed listener boundaries")
		}
		if conflict := bindings.Conflict(c.Site); conflict != "" {
			t.Fatal(conflict)
		}
		bindings.Add(c.Site)
	}
}

func TestListenFamilyAndInvalidInputs(t *testing.T) {
	for directive, want := range map[string][]string{
		"listen 8080;":                    {"0.0.0.0"},
		"listen [::]:8080;":               {"::"},
		"listen [::]:8080;listen *:8080;": {"0.0.0.0", "::"},
		"listen [::1];":                   {"::1"},
		"listen 127.0.0.1;":               {"127.0.0.1"},
		"listen 127.0.0.1:443 ssl; listen 127.0.0.1:443 quic;": {"127.0.0.1"},
	} {
		c := parseSite(t, "server { "+directive+" server_name a.test; proxy_pass http://app; }")
		if !c.Recommended || !slices.Equal(c.Site.ListenAddresses, want) {
			t.Fatal(directive, c)
		}
	}
	for _, directive := range []string{
		"listen hostname:8080;", "listen 127.0.0.1:8443 proxy_protocol;", "listen [::]:443 ipv6only=off;",
		"listen 127.0.0.1:443 ssl; listen 192.0.2.1:443 quic;", "listen 127.0.0.1:443 ssl; listen 192.0.2.1:443;",
		"listen 80; listen 127.0.0.1:80;", "listen 80; listen host:80;", "listen [::1]:0;", "listen 127.0.0.1:70000;",
	} {
		c := parseSite(t, "server { "+directive+" server_name a.test; proxy_pass http://app; }")
		if c.Supported || c.Recommended || c.Site.Enabled {
			t.Fatal(directive, c)
		}
	}
	c := parseSite(t, "stream { server { listen 127.0.0.1:7654 udp;proxy_pass 127.0.0.1:7655; } }")
	if !c.Recommended || !slices.Equal(c.Site.ListenAddresses, []string{"127.0.0.1"}) {
		t.Fatal(c)
	}
}
