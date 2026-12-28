package proxy

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"mogate/internal/model"
	"mogate/internal/nginximport"
)

func importedConditional(t *testing.T, body string) model.Site {
	t.Helper()
	plan, err := nginximport.ParseConfig("server {listen 8080; server_name app.local; "+body+"}", nginximport.ParseOptions{DefaultEnabled: true})
	if err != nil || len(plan.Candidates) != 1 || !plan.Candidates[0].Recommended {
		t.Fatal(plan, err)
	}
	// Exercise the serialized configuration and the copy used at reload time.
	data, err := json.Marshal(plan.Candidates[0].Site)
	if err != nil {
		t.Fatal(err)
	}
	var site model.Site
	if err := json.Unmarshal(data, &site); err != nil {
		t.Fatal(err)
	}
	return site
}

func TestNginxConditionalAssignments(t *testing.T) {
	site := importedConditional(t, `
		set $guard "$scheme|$host|$request_method|$uri";
		set $dest "/";
		if ($request_uri ~ "^(?<path_only>/[^?]*)") { set $dest $path_only; }
		set $lookup "$uri|$arg_item";
		if ($lookup ~ "^/(book/(page|index)|topic/[^/]+/show)[.]php[|][1-9][0-9]*$") {
			set $dest "$dest?item=$arg_item";
		}
		if ($uri = "/home.php") { set $dest "/"; }
		if ($guard ~ "^http[|]app[.]local[|](GET|HEAD)[|]/(?![.]well-known/(acme-challenge|pki-validation)/)") {
			return 301 "https://new.example$dest";
		}
		location / { return 404; }
	`)
	m, _ := setup(t)
	site.ListenPort = siteFor(t, "").ListenPort
	load(t, m, site)
	for _, tc := range []struct {
		method, path, target string
		code                 int
	}{
		{"GET", "/book/page.php?item=123&secret=never", "https://new.example/book/page.php?item=123", 301},
		{"GET", "/book/page.php?Item=45&item=bad", "https://new.example/book/page.php?item=45", 301},
		{"GET", "/book/page.php?item=%31", "https://new.example/book/page.php", 301},
		{"GET", "/book/page.php?item=0", "https://new.example/book/page.php", 301},
		{"GET", "/topic/world/show.php?secret=no&item=1", "https://new.example/topic/world/show.php?item=1", 301},
		{"GET", "/search/a%3Fb%20c%23d?item=3", "https://new.example/search/a%3Fb%20c%23d", 301},
		{"HEAD", "/home.php?secret=no", "https://new.example/", 301},
		{"POST", "/book/page.php?item=123", "", 404},
		{"GET", "/.well-known/acme-challenge/file", "", 404},
		{"GET", "/.well-known/pki-validation/file", "", 404},
	} {
		h, _ := fetchPath(t, site, tc.method, tc.path, tc.code)
		if got := h.Get("Location"); got != tc.target {
			t.Errorf("%s %s: got %q, want %q", tc.method, tc.path, got, tc.target)
		}
	}
}

func TestNginxConditionalScopes(t *testing.T) {
	site := importedConditional(t, `
		set $kind "public";
		if ($arg_mode !~* "^hidden$") { set $kind "book"; set $path "/$kind"; }
		location /a/ {
			if ($kind = "book") { rewrite ^/a/(.*)$ $invalid last; }
			return 404;
		}
	`)
	if err := ValidateSite(site); err == nil {
		t.Fatal("accepted unknown variable")
	}
	site = importedConditional(t, `
		set $kind "public";
		if ($arg_mode !~* "^hidden$") { set $kind "book"; set $path "/$kind"; }
		location /a/ {
			if ($kind = "book") { rewrite ^/a/(.*)$ /$kind/$1 last; }
			return 404;
		}
		location /book/ { return 403; }
		location /b/ {
			if ($request_uri ~ "^/b/([0-9]+)$") { set $dest "$path/$1"; return 307 "https://new.example$dest"; }
			return 404;
		}
		location /c/ {
			if ($uri = "/c/special") { set $path "/override"; }
			return 302 https://new.example$path;
		}
	`)
	m, _ := setup(t)
	site.ListenPort = siteFor(t, "").ListenPort
	load(t, m, site)
	fetchPath(t, site, "GET", "/a/1", 403)
	fetchPath(t, site, "GET", "/a/2?mode=HIDDEN", 404)
	h, _ := fetchPath(t, site, "GET", "/b/3", 307)
	if h.Get("Location") != "https://new.example/book/3" {
		t.Fatal(h)
	}
	for path, want := range map[string]string{"/c/regular": "/book", "/c/special": "/override"} {
		h, _ = fetchPath(t, site, "GET", path, 302)
		if h.Get("Location") != "https://new.example"+want {
			t.Fatal(path, h)
		}
	}
}

func TestNginxAssignmentLimits(t *testing.T) {
	for _, rule := range []string{
		`set $host "wrong";`,
		`set $arg_name "wrong";`,
		`set $value "$undefined";`,
		`if ($uri ~ "^(?<host>/.*)$") { set $value "$host"; }`,
		`if ($uri ~ "^(?<saved>/.*)$") { set $value "$saved"; } set $other $saved;`,
		strings.Repeat("set $a 0;", 65),
	} {
		site := importedConditional(t, rule+" location / {return 404;}")
		if err := ValidateSite(site); err == nil {
			t.Fatal("accepted invalid assignment", rule)
		}
	}
	site := importedConditional(t, `set $dest $http_x_path; return 302 https://new.example$dest;`)
	r, err := compile(site, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{".elsewhere/", ":1234/", "@other.test/", "\\other.test", "/a\r\nb", strings.Repeat("a", maxExpansion+1)} {
		req := httptest.NewRequest("GET", "http://app.local/", nil)
		req.Header.Set("X-Path", input)
		s := &requestState{request: req}
		if err := r.plan(s); err == nil || s.redirect != "" {
			t.Fatalf("accepted invalid redirect for %q", input[:min(30, len(input))])
		}
	}
}

func TestNginxConditionalStatus(t *testing.T) {
	site := importedConditional(t, `
  if ( $uri ~ "^/\.well-known/.*\.(php|zip)$" ) { return 403; }
  location ^~ /.well-known/ { return 404 "ordinary"; }
  location / {
   if ($arg_hide = 1) { return 404; }
   return 404 "ordinary";
  }
 `)
	m, _ := setup(t)
	site.ListenPort = siteFor(t, "").ListenPort
	load(t, m, site)
	for _, tc := range []struct {
		path     string
		code     int
		ordinary bool
	}{
		{"/.well-known/a.php", 403, false}, {"/.well-known/a.zip?item=test", 403, false},
		{"/.well-known/a.txt", 404, true}, {"/?hide=1", 404, false}, {"/", 404, true},
	} {
		h, body := fetchPath(t, site, "GET", tc.path, tc.code)
		if h.Get("Location") != "" || strings.Contains(body, "ordinary") != tc.ordinary {
			t.Fatal(tc, h, body)
		}
	}
	original := site.Web.Rewrites[0]
	for _, change := range []func(*model.Rewrite){
		func(r *model.Rewrite) { r.Code = 500 },
		func(r *model.Rewrite) { r.When = nil },
		func(r *model.Rewrite) { r.NginxReturn = false },
		func(r *model.Rewrite) { r.Replacement = "/target" },
		func(r *model.Rewrite) { r.Pattern = "^" },
	} {
		rule := original
		change(&rule)
		site.Web.Rewrites[0] = rule
		if err := ValidateSite(site); err == nil {
			t.Fatalf("invalid return accepted: %+v", rule)
		}
	}
}
