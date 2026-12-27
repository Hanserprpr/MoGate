package nginximport

import (
	"strings"
	"testing"
)

func parseSite(t *testing.T, config string) ImportCandidate {
	t.Helper()
	plan, err := ParseConfig(config, ParseOptions{})
	if err != nil || len(plan.Candidates) != 1 {
		t.Fatalf("unexpected import plan %v, err=%v", plan, err)
	}
	return plan.Candidates[0]
}

func TestMixedLocations(t *testing.T) {
	c := parseSite(t, `
	upstream pool { server app1:8001 weight=3; server app2:8002; }
	server {
		server_name shop.test;
		root /srv/shop/dist;
		index home.html;
		location / { try_files $uri $uri/ /home.html; }
		location ^~ /assets/ { expires 7d; try_files $uri =404; }
		location /files/ { alias /srv/uploads/; index list.html; }
		location /api/ { proxy_pass http://pool; }
		location = /api/version { proxy_pass https://version.test/version.json; }
		location /api/v2/ { proxy_pass http://pool/v3/; }
		location /ws/ { proxy_pass http://ws.test/; }
	}`)
	s := c.Site
	if !c.Recommended || !c.Supported || s.Upstream != "" || len(s.Upstreams) != 0 || len(s.Routes) != 7 {
		t.Fatal(c)
	}
	root, assets, files, api, version, v2, ws := s.Routes[0], s.Routes[1], s.Routes[2], s.Routes[3], s.Routes[4], s.Routes[5], s.Routes[6]
	if root.Path != "/" || !root.SPA || root.Root != "/srv/shop/dist" || root.Index != "home.html" || root.Alias {
		t.Fatal(root)
	}
	if assets.Root != root.Root || assets.Path != "/assets/" || assets.Index != root.Index || assets.SPA || assets.CacheSeconds != 604800 {
		t.Fatal(assets)
	}
	if !files.Alias || files.Root != "/srv/uploads" || files.Index != "list.html" {
		t.Fatal(files)
	}
	if !api.AutoSlash || version.AutoSlash || root.AutoSlash || api.StripPrefix || api.Root != "" || len(api.Upstreams) != 2 || api.Upstreams[0].Weight != 3 || api.Upstreams[1].URL != "http://app2:8002" {
		t.Fatal(api)
	}
	if !version.Exact || version.Path != "/api/version" || !version.StripPrefix || version.Upstreams[0].URL != "https://version.test/version.json" {
		t.Fatal(version)
	}
	if !v2.StripPrefix || v2.Upstreams[0].URL != "http://app1:8001/v3/" || !ws.StripPrefix || ws.Upstreams[0].URL != "http://ws.test/" {
		t.Fatal(v2, ws)
	}
}

func TestDefaultAndPartialLocations(t *testing.T) {
	for _, body := range []string{
		"root /srv/www;",
		"location / { root /srv/www; }",
		"root /srv/www; location /api/ { proxy_pass http://backend; }",
		"root /srv/www; location = / { proxy_pass http://landing; }",
	} {
		c := parseSite(t, "server { server_name app.test; "+body+" }")
		rules := c.Site.Routes
		if !c.Recommended || !c.Supported || c.Site.Upstream != "" || len(rules) == 0 {
			t.Fatal(c)
		}
		if d := rules[len(rules)-1]; d.Path != "/" || d.Exact || d.Root != "/srv/www" || d.SPA || d.Index != "index.html" {
			t.Fatal(d)
		}
	}
	c := parseSite(t, "server { server_name app.test; location /api/ { proxy_pass http://backend; } }")
	if !c.Recommended || c.Site.Upstream != "" || len(c.Site.Routes) != 1 || c.Site.Routes[0].Path != "/api/" {
		t.Fatal("partial route became a default proxy", c)
	}
	c = parseSite(t, "server { server_name app.test; root /srv/www; location / { proxy_pass http://main; } location /a/ { proxy_pass http://a; } }")
	if !c.Recommended || c.Site.Upstream != "http://main" || len(c.Site.Routes) != 1 || c.Site.Routes[0].Path != "/a/" {
		t.Fatal(c)
	}
}

func TestUnsupportedLocationNeverAutoImportsPartialSite(t *testing.T) {
	for body, warning := range map[string]string{
		"location / { include access.conf; }":           "include",
		"location / { try_files $uri @backend; }":       "try_files",
		"location / { proxy_pass http://$host; }":       "动态",
		"location / { proxy_pass https://app/a?b=c; }":  "查询",
		"location / { location /child { root /tmp; } }": "嵌套",
		"location / { auth_basic test; }":               "auth_basic",
		"location ~* /php { fastcgi_pass app; }":        "正则",
		"location = /a { alias /srv/file.txt; }":        "单文件",
		"location /x { root $tenant; }":                 "动态",
		"location /x { root relative; }":                "绝对目录",
		"location /x { deny all; }":                     "deny",
		"location /x { internal; }":                     "internal",
		"location /x { return 403 '$request_uri'; }":    "return",
		"location /x { } location /x { }":               "重复",
		"location / { } location / { }":                 "重复",
		"location / { } location /x { alias /; }":       "根目录",
	} {
		c := parseSite(t, "server { server_name app.test; root /srv/www; location /api/ { proxy_pass http://backend; } "+body+" }")
		if c.Recommended || c.Supported || !strings.Contains(strings.Join(c.Warnings, " "), warning) {
			t.Errorf("%s: supported=%v warnings=%v", body, c.Supported, c.Warnings)
		}
	}
}

func TestReturnFixedBodyAndInheritedErrorPolicy(t *testing.T) {
	c := parseSite(t, `http {
		default_type text/plain;
		charset utf-8;
		proxy_intercept_errors on;
		error_page 500 = @parent;
		server {
			server_name app.test;
			error_page 502 504 =503 @msg;
			location @msg { return 503 custom_body; }
			location /x { return 403 custom_body; }
			location / { proxy_intercept_errors off; proxy_pass http://app; }
		}
	}`)
	if !c.Recommended || len(c.Site.Routes) != 3 || c.Site.Web == nil || len(c.Site.Web.ErrorPages) != 2 ||
		c.Site.Web.ErrorPages[0].Named != "@msg" || c.Site.Web.ErrorPages[1].Status != 503 ||
		c.Site.Web.InterceptErrors != "on" || c.Site.Routes[2].Policy.InterceptErrors != "off" {
		t.Fatal(c)
	}
	r := c.Site.Routes[1]
	if r.StatusBody != "custom_body" || r.Status != 403 || r.StatusContentType != "text/plain; charset=utf-8" {
		t.Fatal(r)
	}
}

func TestHTTPDefaults(t *testing.T) {
	c := parseSite(t, `http {
		root /srv/global;
		index global.html;
		expires 30m;
		server { server_name app.test; index local.html; location /api/ { proxy_pass http://backend; } }
	}`)
	rules := c.Site.Routes
	if !c.Recommended || len(rules) != 2 || rules[1].Root != "/srv/global" || rules[1].Index != "local.html" || rules[1].CacheSeconds != 1800 {
		t.Fatal(c)
	}
	c = parseSite(t, "http { deny all; server { server_name app.test; root /srv/private; } }")
	if c.Recommended || c.Supported {
		t.Fatal("ignored http-level access control")
	}
}
