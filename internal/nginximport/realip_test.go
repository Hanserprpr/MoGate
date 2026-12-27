package nginximport

import (
	"slices"
	"testing"
)

func TestScopedRealIPAndLogging(t *testing.T) {
	plan, err := ParseConfig(`http {
  set_real_ip_from 192.0.2.1;
  real_ip_header X-Forwarded-For;
  real_ip_recursive on;
  log_format minimal '$uri rid=$upstream_http_x_request_id';
  server {server_name a.test; access_log /tmp/a minimal;
    set_real_ip_from 2001:db8::/32; set_real_ip_from 10.2.3.4;
    location /assets/ {access_log off; proxy_pass http://assets;}
    location / {proxy_pass http://app;}
  }
  server {server_name b.test; real_ip_recursive off; proxy_pass http://app;}
 }`, ParseOptions{})
	if err != nil || len(plan.Candidates) != 2 {
		t.Fatal(plan, err)
	}
	a, b := plan.Candidates[0], plan.Candidates[1]
	if !a.Recommended || !b.Recommended {
		t.Fatal(a, b)
	}
	ip := a.Site.Web.RealIP
	if ip.Header != "X-Forwarded-For" || !ip.Recursive || !slices.Equal(ip.TrustedProxies, []string{"2001:db8::/32", "10.2.3.4/32"}) {
		t.Fatal(ip)
	}
	if other := b.Site.Web.RealIP; other.Recursive || !slices.Equal(other.TrustedProxies, []string{"192.0.2.1/32"}) {
		t.Fatal(other)
	}
	if a.Site.Web.AccessLog.Format != "$uri rid=$upstream_http_x_request_id" || !a.Site.Routes[0].Policy.AccessLogOff {
		t.Fatal(a)
	}
	for _, raw := range []string{"set_real_ip_from hostname;", "real_ip_header proxy_protocol;", "real_ip_recursive yes;", "location /a {set_real_ip_from 127.0.0.1; proxy_pass http://app;}"} {
		c := parseSite(t, "server {server_name a.test; proxy_pass http://app;"+raw+"}")
		if c.Supported || c.Recommended {
			t.Fatal(raw, c)
		}
	}
}
