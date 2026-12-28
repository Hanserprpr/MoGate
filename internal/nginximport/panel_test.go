package nginximport

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const panelRedirect = `
set $isRedirection 1;
if ($server_port != 443) { set $isRedirection 2; }
if ( $uri ~ \.well-known/ ) { set $isRedirection 1; }
if ($isRedirection != 1) { rewrite ^(/.*)$ https://$host$1 permanent; }`

const panelChallenge = `
set $well_known '';
if ( $uri ~ "^/.well-known/" ) {
  set_by_lua_block $well_known {
    -- read a local verification file
    local path = ngx.var.document_root .. ngx.var.uri
    local fp = io.open(path, "r")
    if fp then return fp:read("*a") end
    return ""
  }
}
if ( $well_known != "" ) { return 200 $well_known; }
`

func TestPanelVhosts(t *testing.T) {
	const dir = "/www/server/panel/vhost/nginx/"
	files := map[string]string{
		dir + "app.conf": `server {
   listen 80; listen 443 ssl; listen 443 quic; http3 on;
   server_name app.test; root /srv/app;
   include enable-php-00.conf;
   ` + panelRedirect + `
   error_page 497 https://$host$request_uri;
   location ^~ / { proxy_pass http://127.0.0.1:8080; }
   location /.well-known { allow all; }
   if ( $uri ~ "^/\.well-known/.*\.(php|js|zip)$" ) {return 403;}
  }`,
		dir + "html_docs.conf": `server {
   listen 443 ssl; server_name docs.test; root /srv/static;
   include /www/server/panel/vhost/nginx/well-known/docs.test.conf;
   location ~ \.well-known {allow all;}
   if ($uri ~ "^/\.well-known/.*\.php$") {return 403;}
  }`,
		dir + "well-known/docs.test.conf":           panelChallenge,
		"/www/server/nginx/conf/enable-php-00.conf": "include fastcgi_params;",
		"/www/server/nginx/conf/fastcgi_params":     "# empty fixture",
		dir + "phpfpm_status.conf":                  "server {server_name 127.0.0.1; allow 127.0.0.1; deny all; root /srv/status;}",
	}
	plan, err := ParseLocalNginx([]string{dir + "app.conf", dir + "html_docs.conf", dir + "phpfpm_status.conf"}, ParseOptions{DefaultEnabled: true, ReadFile: func(path string) ([]byte, error) {
		data, ok := files[path]
		if !ok {
			return nil, fs.ErrNotExist
		}
		return []byte(data), nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Candidates) != 3 || len(plan.Warnings) > 0 {
		t.Fatal(err, plan.Warnings)
	}
	for _, c := range plan.Candidates[:2] {
		if !c.Supported || c.Recommended || c.Site.Enabled || len(c.Site.ImportReview) == 0 || len(c.Site.Routes) != 2 || c.Site.Web == nil || len(c.Site.Web.Rewrites) != 1 || c.Site.Web.Rewrites[0].Code != 403 {
			t.Fatal(c)
		}
	}
	a, b := plan.Candidates[0], plan.Candidates[1]
	if !a.Site.HTTP3Enabled || !a.RedirectMerged || !a.Site.ForceHTTPS || a.Site.Web.RedirectPort != 80 || a.Site.Web.RedirectCode != 301 || a.Site.Routes[0].Upstreams[0].URL != "http://127.0.0.1:8080" {
		t.Fatal(a)
	}
	if !strings.Contains(strings.Join(b.Site.ImportReview, " "), "Lua") || b.Site.Routes[0].Root != "/srv/static" || !b.Site.Routes[0].Regex {
		t.Fatal(b)
	}
	if plan.Candidates[2].Supported {
		t.Fatal("status endpoint should stay unsupported")
	}
}

func TestPanelRejectsPartialRules(t *testing.T) {
	for _, body := range []string{
		"location /.well-known {allow 127.0.0.1;}", "location /.well-known {allow all; deny all;}",
		"deny all; location /.well-known {allow all;}", "location /private {allow all;}",
		"error_page 497 https://other.test$request_uri;", "error_page 497 404 https://$host$request_uri;",
		"include enable-php-00.conf;", "if ($uri = /) {return 403 secret;}",
		strings.Replace(panelRedirect, "$host$1", "other.test$1", 1),
		strings.Replace(panelRedirect, "set $isRedirection 2;", "set $isRedirection 2; return 403;", 1),
	} {
		c := parseSite(t, "server {listen 80; listen 443 ssl; server_name app.test;root /srv/app;"+body+"}")
		if c.Supported || c.Site.ForceHTTPS {
			t.Errorf("partially accepted: %s", body)
		}
	}
}

func TestMainConfigRelativeIncludes(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "sites"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"nginx.conf":         "http {include sites/example.conf;}",
		"sites/example.conf": "server {server_name x.test; include common.conf;}",
		"common.conf":        "root /srv/correct;",
		"sites/common.conf":  "root /srv/incorrect;",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	p, err := ParseLocalNginx([]string{filepath.Join(dir, "nginx.conf")}, ParseOptions{})
	if err != nil || len(p.Candidates) != 1 || p.Candidates[0].Site.Routes[0].Root != "/srv/correct" {
		t.Fatal(p, err)
	}
}

func TestPanelRedirectListeners(t *testing.T) {
	for _, tc := range []struct {
		listeners string
		merge     bool
		warning   string
	}{
		{"listen 80; listen 8080;", true, "8080"},
		{"listen 127.0.0.1:80;", false, "未导入端口 80"},
		{"listen 8443 ssl;", false, "8443"},
		{"", false, "仅保留 HTTPS"},
	} {
		c := parseSite(t, "server {server_name x.test; listen 443 ssl;"+tc.listeners+panelRedirect+"root /srv/static;}")
		if !c.Supported || c.Recommended || c.Site.ForceHTTPS != tc.merge || c.RedirectMerged != tc.merge ||
			(tc.merge && c.Site.Web.RedirectPort != 80) || !strings.Contains(strings.Join(c.Site.ImportReview, " "), tc.warning) {
			t.Fatal(tc, c)
		}
	}
}

func TestPanelVerificationIsolation(t *testing.T) {
	for _, snippet := range []string{panelChallenge + "deny all;", strings.Replace(panelChallenge, "$well_known", "$other", 1), "set_by_lua_block $other { return 1; }"} {
		plan, err := ParseConfig("server {server_name app.test;root /srv/app; include well-known/app.conf;}", ParseOptions{ReadFile: func(string) ([]byte, error) { return []byte(snippet), nil }})
		if err != nil || len(plan.Candidates) != 1 || plan.Candidates[0].Supported {
			t.Fatal(err, plan)
		}
	}
}

func TestPanelSplitRedcert(t *testing.T) {
	guard := strings.ReplaceAll(strings.Replace(panelRedirect, "\\.well-known/", "/\\.well-known/", 1), "$isRedirection", "$isRedcert")
	p, err := ParseConfig("server {listen 80;listen [::]:80;listen 443 ssl;server_name app.test;root /srv/app;"+guard+
		" error_page 497 https://$host$request_uri;location /.well-known {allow all;}location / {proxy_pass http://localhost:3000;proxy_set_header X-Real-Port $remote_port;}}", ParseOptions{})
	if err != nil || len(p.Candidates) != 2 {
		t.Fatal(err, p)
	}
	a, b := p.Candidates[0], p.Candidates[1]
	if !a.Supported || !b.Supported || a.Site.Enabled || b.Site.Enabled || a.Site.ListenPort != 80 || len(a.Site.ListenAddresses) != 2 || b.Site.ListenPort != 443 || !b.Site.TLSEnabled || !b.Site.Web.Redirect497 || !a.Site.Web.BaotaCompat || len(a.Site.Web.Rewrites) != 1 || a.Site.Web.Rewrites[0].When[0].Op != "nregex" || len(b.Site.Web.Rewrites) != 0 {
		t.Fatal(a, b)
	}
}

func TestPanelNonRedirectPair(t *testing.T) {
	p, err := ParseConfig("server {listen 80;listen 443 ssl;server_name auth.test;root /srv/app;error_page 497 https://$host$request_uri; location /.well-known {allow all;}location / {proxy_pass http://localhost:3000;}}", ParseOptions{})
	if err != nil || len(p.Candidates) != 2 {
		t.Fatal(err, p)
	}
	for _, c := range p.Candidates {
		if c.Site.Enabled || !c.Supported || c.Site.ForceHTTPS || c.Site.Web == nil || !c.Site.Web.BaotaCompat || c.Site.Web.Redirect497 != c.Site.TLSEnabled {
			t.Fatal(c)
		}
	}
}
