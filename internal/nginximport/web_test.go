package nginximport

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestImportOriginHeaderValidation(t *testing.T) {
	for _, args := range []string{`X-Origin-Verify`, `X-Origin-Verify "" extra`, `x-origin-verify fixed-test-value`} {
		c := parseSite(t, "server {server_name origin.test; location /api/ {proxy_pass http://app/; proxy_set_header "+args+";}}")
		if c.Recommended || c.Supported {
			t.Errorf("accepted invalid proxy_set_header %s", args)
		}
		data, err := json.Marshal(c)
		if err != nil || strings.Contains(string(data), "fixed-test-value") {
			t.Fatal("unsafe preview", err)
		}
	}
}

func TestAdvancedHTTPConversion(t *testing.T) {
	c := parseSite(t, `http {
		map $http_x_tenant $tier { default basic; trial paid; }
		upstream back { least_conn; server app1:8000; server app2:8000 backup; }
		server {
			listen 8080; server_name app.test;
			root /srv/example;
			index index.php index.html;
			access_log /tmp/example.log;
			gzip on; gzip_types application/json;
			error_page 404 502 /error.html;
			client_max_body_size 4m;
			location / { try_files $uri $uri/ /index.php?$query_string; }
			location ~ \.php$ { fastcgi_pass unix:/run/php.sock; fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name; }
			location ^~ /api/ {
				proxy_pass http://back;
				proxy_set_header Host $host;
				proxy_set_header X-Tier $tier;
				proxy_hide_header X-Private;
				add_header X-Edge test always;
				proxy_read_timeout 3m;
				proxy_buffering off;
				proxy_next_upstream_tries 2;
			}
			location ~* ^/old/(.*)$ { return 308 /new/$1; }
			location /private { return 403; }
		}
	}`)
	s := c.Site
	if !c.Supported || !c.Recommended || len(s.Routes) != 5 || s.LBStrategy != "least_conn" || s.Web == nil {
		t.Fatal(c.Warnings)
	}
	if len(s.Web.Maps) != 1 || s.Web.AccessLog == nil || !s.Web.Compression.Gzip || len(s.Web.ErrorPages) != 2 || s.Web.Proxy.MaxBodyBytes != 4<<20 {
		t.Fatal(s.Web)
	}
	if s.Routes[0].Index != "index.php" || s.Routes[0].Indexes[0] != "index.html" || len(s.Routes[0].TryFiles) != 3 {
		t.Fatal(s.Routes[0])
	}
	php, api, redirect := s.Routes[1], s.Routes[2], s.Routes[3]
	if php.Path != `\.php$` || !php.Regex || php.App == nil || php.App.Root != "/srv/example" || php.App.Address != "unix:/run/php.sock" {
		t.Fatal(php)
	}
	if !api.Priority || !api.Upstreams[1].Backup || api.Policy == nil || api.Policy.Proxy.ReadTimeoutSec != 180 ||
		api.Policy.Proxy.Buffering != "off" || api.Policy.Proxy.RetryCount() != 1 || len(api.Policy.RequestHeaders) != 2 || len(api.Policy.ResponseHeaders) != 2 {
		t.Fatal(api)
	}
	if !redirect.Regex || !redirect.IgnoreCase || redirect.Redirect.Code != 308 || s.Routes[4].Status != 403 {
		t.Fatal(redirect)
	}
	var found bool
	for _, row := range c.Report {
		if row.Directive == "proxy_set_header" && row.Line > 1 && row.Scope == "location ^~ /api/" && row.Status == "converted" {
			found = true
		}
	}
	if !found {
		t.Fatal("missing directive details")
	}
}

func TestImportReviewAndAuthorization(t *testing.T) {
	c := parseSite(t, `server {server_name a.test; location / {proxy_pass http://app; custom_module a;} }`)
	if !c.Supported || c.Recommended || !strings.Contains(strings.Join(c.Warnings, " "), "custom_module") {
		t.Fatal(c)
	}
	c = parseSite(t, `server {server_name a.test; auth_request /check;
	location = /check { internal; proxy_pass http://auth:80/check; proxy_pass_request_body off; proxy_set_header Content-Length ""; }
	location / {proxy_pass http://app;}}`)
	if !c.Supported || c.Site.Web.Auth.URL != "http://auth:80/check" || len(c.Site.Routes) != 1 || c.Site.Routes[0].Status != 404 {
		t.Fatal(c)
	}
	c = parseSite(t, `server {server_name a.test;return 301 https://abc;}`)
	if !c.Recommended || c.Site.Routes[0].Redirect.Location != "https://abc" {
		t.Fatal(c)
	}
}

func TestStreamImport(t *testing.T) {
	plan, err := ParseConfig(`stream {
		upstream backend {server 127.0.0.1:443;}
		map $ssl_preread_server_name $destination { a.test backend; default 127.0.0.1:1443; }
		server { listen 8443; ssl_preread on; proxy_pass $destination; }
		server { listen 15353 udp; allow 127.0.0.1; deny all; proxy_pass 127.0.0.1:5353; proxy_timeout 5s; }
	}`, ParseOptions{})
	if err != nil || len(plan.Candidates) != 2 {
		t.Fatal(plan, err)
	}
	a, b := plan.Candidates[0], plan.Candidates[1]
	if !a.Recommended || a.Site.Stream.Target != "127.0.0.1:1443" || a.Site.Stream.SNI[0].Target != "127.0.0.1:443" || a.Site.Mode != "bypass" {
		t.Fatal(a)
	}
	if !b.Recommended || b.Site.Stream.Protocol != "udp" || b.Site.Stream.IdleTimeoutSec != 5 || len(b.Site.Stream.AllowedCIDRs) != 1 {
		t.Fatal(b)
	}
}

func TestCanonicalHTTPSRedirect(t *testing.T) {
	c := parseSite(t, `server {listen 80; server_name x.test;return 308 https://$host$request_uri;}
 server {listen 443 ssl; server_name x.test; location / {proxy_pass http://app:80;}}`)
	if !c.Supported || !c.Recommended || !c.RedirectMerged || c.Site.Web == nil || c.Site.Web.RedirectPort != 80 || c.Site.Web.RedirectCode != 308 {
		t.Fatal(c)
	}
	c = parseSite(t, `server {listen 8081; server_name x.test;return 307 https://$host$request_uri;}`)
	if !c.Recommended || len(c.Site.Routes) != 1 || c.Site.Routes[0].Redirect == nil || c.Site.Routes[0].Redirect.Code != 307 {
		t.Fatal(c)
	}
	c = parseSite(t, `server {listen 8081; server_name x.test;return 308 https://$host/new;}`)
	if !c.Recommended || c.Site.Routes[0].Redirect.Location != "https://$host/new" {
		t.Fatal(c)
	}
	c = parseSite(t, `server {listen 127.0.0.1:8010; server_name x.test;proxy_pass http://app;}`)
	if !c.Supported || !c.Recommended || len(c.Site.ListenAddresses) != 1 || c.Site.ListenAddresses[0] != "127.0.0.1" {
		t.Fatal("would have widened a private listener")
	}
}

func TestStreamImportPreservesACLOrder(t *testing.T) {
	for _, rules := range []string{"deny all; allow 127.0.0.1;", "allow 127.0.0.1; deny all; allow 10.0.0.0/8;", "allow 127.0.0.1; deny 10.0.0.0/8;", "allow all; deny all;"} {
		c := parseSite(t, "stream {server {listen 15123; "+rules+" proxy_pass 127.0.0.1:7000;}}")
		if c.Supported || c.Recommended {
			t.Fatalf("accepted %s", rules)
		}
	}
}

func TestCacheInheritanceAndLogFormat(t *testing.T) {
	c := parseSite(t, `http {
		map $http_upgrade $connection_upgrade {default upgrade; '' close;}
		log_format small '$host "$request" ' '$status $body_bytes_sent';
		proxy_cache_valid 200 7m;
		server {
			server_name example.org;
			access_log /dev/stdout small;
			location /public/ {proxy_cache public; proxy_pass http://app;}
			location /private/ {proxy_cache off; proxy_cache_valid 10m; proxy_pass http://app;}
			location / {proxy_pass http://app;}
		}
	}`)
	if !c.Recommended || c.Site.Web == nil || c.Site.Web.Cache != nil || c.Site.Web.AccessLog == nil || c.Site.Web.AccessLog.Format != `$host "$request" $status $body_bytes_sent` || !c.Site.Web.AccessLog.Stdout || c.Site.Web.Maps[0].Cases[0].Match != "" {
		t.Fatal(c)
	}
	if len(c.Site.Routes) != 2 || c.Site.Routes[0].Policy.Cache.TTL != 420 || c.Site.Routes[1].Policy != nil {
		t.Fatal(c.Site.Routes)
	}
	c = parseSite(t, `server {server_name example.org; proxy_cache foo;proxy_cache_valid 3m;location /private/ {proxy_cache_valid 1m;proxy_cache off;proxy_pass http://app;} location / {proxy_pass http://app;}}`)
	if !c.Recommended || c.Site.Web.Cache.TTL != 180 || c.Site.Routes[0].Policy.Cache.TTL != 0 {
		t.Fatal(c)
	}
	c = parseSite(t, `http { log_format secrets '$http_cookie'; server {server_name test; access_log /tmp/file secrets; location / {proxy_pass http://app;}}}`)
	if !c.Supported || c.Recommended || c.Site.Web.AccessLog.Format != "" {
		t.Fatal(c)
	}
}

func TestImportReportMatchesDirective(t *testing.T) {
	c := parseSite(t, `server {server_name example.org; error_page 404 /missing.txt; location / {proxy_pass http://app;}}`)
	for _, d := range c.Report {
		if d.Directive == "error_page" && d.Status == "unsupported" && !c.Supported {
			return
		}
	}
	t.Fatal(c)
}

func TestSharedSnippetAndUpstreamReport(t *testing.T) {
	reads := 0
	plan, err := ParseConfig(`http {upstream api {least_conn;server one:80;server two:80 backup;}
	server {server_name one.test;location / {include common.conf; proxy_pass http://api;}}
	server {server_name two.test;location / {include common.conf; proxy_pass http://api;}}}`, ParseOptions{ReadFile: func(string) ([]byte, error) {
		reads++
		return []byte("proxy_read_timeout 20s;"), nil
	}})
	if err != nil || len(plan.Candidates) != 2 || reads != 1 {
		t.Fatal(err, reads, plan)
	}
	for _, c := range plan.Candidates {
		if !c.Recommended || len(c.Site.Routes) != 1 || c.Site.Routes[0].Policy.Proxy.ReadTimeoutSec != 20 {
			t.Fatal(c)
		}
		count := 0
		for _, row := range c.Report {
			if row.Scope == "upstream api" {
				count++
			}
		}
		if count != 3 {
			t.Fatal(c.Report)
		}
	}
}

func TestImplicitHTTPContext(t *testing.T) {
	c := parseSite(t, `map $http_x_tenant $tier {default free; paid pro;}
	log_format tiny '$host $status';
	server {server_name implicit.test;access_log /dev/stdout tiny;location / {proxy_pass http://app; proxy_set_header X-Tier $tier;}}`)
	if !c.Recommended || c.Site.Web == nil || len(c.Site.Web.Maps) != 1 || c.Site.Web.AccessLog == nil || c.Site.Web.AccessLog.Format != "$host $status" {
		t.Fatal(c)
	}
}

func TestStreamInheritedGuards(t *testing.T) {
	c := parseSite(t, `stream {
		allow 127.0.0.1; deny all; proxy_timeout 30s; ssl_preread on;
		proxy_upload_rate 4m; proxy_download_rate 4096k;
		map $ssl_preread_server_name $up {hostnames; .example.org 127.0.0.1:443; default 127.0.0.1:9443;}
		server {listen 8843; proxy_timeout 5s; proxy_pass $up;}
	}`)
	s := c.Site.Stream
	if !c.Recommended || s.IdleTimeoutSec != 5 || len(s.AllowedCIDRs) != 1 || s.AllowedCIDRs[0] != "127.0.0.1" || len(s.SNI) != 2 || s.SNI[0].Name != "example.org" || s.SNI[1].Name != "*.example.org" || s.LimitRateKB != 4096 {
		t.Fatal(c)
	}
	for _, global := range []string{"allow 127.0.0.1; deny all;", "include acl.conf;", "proxy_upload_rate 1m;"} {
		c := parseSite(t, "stream {"+global+" server {listen 8843; allow 10.0.0.1;deny all; proxy_pass 127.0.0.1:443;}}")
		if c.Supported || c.Recommended {
			t.Fatal(c)
		}
	}
}

func TestLocationRetryAndBufferOverrides(t *testing.T) {
	c := parseSite(t, `server {server_name test; proxy_next_upstream_tries 4; gzip on;
	location /single/ {proxy_pass http://app; proxy_next_upstream off; proxy_buffering off; proxy_buffers 4 32k; gzip_min_length 512;}
	location /other/ {proxy_pass http://app; proxy_next_upstream_tries 1; proxy_next_upstream error timeout;}}`)
	if !c.Recommended || c.Site.Web.Proxy.RetryCount() != 3 || len(c.Site.Routes) != 2 {
		t.Fatal(c)
	}
	for _, loc := range c.Site.Routes {
		if loc.Policy == nil || loc.Policy.Proxy.Retries == nil || loc.Policy.Proxy.RetryCount() != 0 {
			t.Fatal(loc)
		}
	}
	p := c.Site.Routes[0].Policy
	if p.Proxy.Buffering != "off" || p.Compression == nil || !p.Compression.Gzip || p.Compression.MinBytes != 512 {
		t.Fatal(p)
	}
}

func TestServerHeaderGroupsReplaceHTTPDefaults(t *testing.T) {
	plan, err := ParseConfig(`http {
		proxy_set_header X-Parent yes;
		proxy_set_header X-Another value;
		proxy_hide_header X-Hidden;
		add_header X-Parent yes always;
		server {
			server_name override.test;
			proxy_set_header X-Origin-Verify "";
			proxy_set_header X-Server yes;
			add_header X-Server yes always;
			location / { proxy_pass http://app; }
		}
		server { server_name inherit.test; location / { proxy_pass http://app; } }
	}`, ParseOptions{})
	if err != nil || len(plan.Candidates) != 2 {
		t.Fatalf("cannot parse servers: %v", err)
	}
	for i, candidate := range plan.Candidates {
		w := candidate.Site.Web
		if !candidate.Recommended || w == nil || len(w.RequestHeaders) != 2 || len(w.ResponseHeaders) != 2 {
			t.Fatalf("server %d unexpected headers or warnings: %+v %v", i, w, candidate.Warnings)
		}
		if w.ResponseHeaders[0].Name != "X-Hidden" || w.ResponseHeaders[0].Op != "remove" {
			t.Fatal("proxy_hide_header must be independent of add_header")
		}
		if i == 0 {
			if w.RequestHeaders[0].Name != "X-Origin-Verify" || w.RequestHeaders[0].Op != "remove" ||
				w.RequestHeaders[1].Name != "X-Server" || w.ResponseHeaders[1].Name != "X-Server" {
				t.Fatal("server should replace both parent header groups")
			}
		} else if w.RequestHeaders[0].Name != "X-Parent" || w.ResponseHeaders[1].Name != "X-Parent" {
			t.Fatal("a sibling server lost its inherited headers")
		}
	}
}

func TestLocationHeaderInheritanceRequiresReview(t *testing.T) {
	for _, tc := range []struct {
		parent, child string
		review        bool
	}{
		{"proxy_set_header X-Parent yes;", `proxy_set_header X-Origin-Verify "";`, true},
		{"proxy_set_header X-Parent yes;", "proxy_set_header X-Real-IP $remote_addr;", true},
		{"add_header X-Parent yes always;", "add_header X-Local yes always;", true},
		{"proxy_hide_header X-Internal;", "add_header X-Local yes always;", false},
		{"add_header X-Parent yes always;", `proxy_set_header X-Origin-Verify "";`, false},
	} {
		c := parseSite(t, "server { server_name test; "+tc.parent+" location /api/ { proxy_pass http://app/; "+tc.child+" } }")
		if !c.Supported || c.Recommended == tc.review {
			t.Errorf("unexpected recommendation for %s / %s: %v", tc.parent, tc.child, c.Warnings)
		}
		if tc.review && !strings.Contains(strings.Join(c.Warnings, " "), "继承") {
			t.Errorf("missing inheritance warning for %s", tc.child)
		}
	}
}
