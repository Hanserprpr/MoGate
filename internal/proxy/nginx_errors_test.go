package proxy

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"mogate/internal/model"
	"mogate/internal/nginximport"
)

func TestNginxNamedErrors(t *testing.T) {
	m, _ := setup(t)
	m.bindHost = "127.0.0.1"
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "origin=1")
		w.Header().Set("Cache-Control", "public")
		w.Header().Set("Retry-After", "99")
		w.WriteHeader(502)
		_, _ = io.WriteString(w, "origin error")
	}))
	t.Cleanup(up.Close)
	const api = `{"message":"请稍后重试","token":"{{uri}}"}`
	const html = "<p>Unavailable</p>"
	config := fmt.Sprintf(`server {
		server_name app.local;
		error_page 502 504 =503 @page;
		location @page {
			default_type text/html; charset utf-8;
			add_header Retry-After 5 always;
			return 503 '%s';
		}
		location @api {
			default_type application/json; charset utf-8; charset_types application/json;
			add_header Cache-Control "private, no-store" always;
			add_header Retry-After 5 always;
			return 503 '%s';
		}
		location ^~ /api/ {
			error_page 502 504 =503 @api;
			proxy_pass %s;
			proxy_hide_header Cache-Control;
			add_header Cache-Control "private, no-store" always;
		}
		location /origin/ { proxy_pass %s; proxy_intercept_errors on; }
		location /fallback { error_page 504 = @api; return 504; }
		location /original { error_page 504 @api; return 504; }
		location /override { error_page 504 =500 @api; return 504; }
		location /local { return 502; error_page 504 = @api; }
		location /fixed { return 502 'literal'; }
		location / { proxy_pass %s; }
	}`, html, api, up.URL, up.URL, up.URL)
	plan, err := nginximport.ParseConfig(config, nginximport.ParseOptions{DefaultEnabled: true})
	if err != nil || len(plan.Candidates) != 1 || !plan.Candidates[0].Recommended {
		t.Fatal(plan, err)
	}
	s := plan.Candidates[0].Site
	s.ListenPort = siteFor(t, "").ListenPort
	load(t, m, s)
	h, body := fetchPath(t, s, "GET", "/api/data", 502)
	if body != "origin error" || h.Get("Set-Cookie") != "origin=1" || h.Get("Retry-After") != "99" {
		t.Fatal(h, body)
	}
	h, body = fetchPath(t, s, "GET", "/origin/data", 503)
	if body != html || h.Get("Set-Cookie") != "" || h.Get("Retry-After") != "5" || h.Get("Cache-Control") != "no-store" {
		t.Fatal(h, body)
	}
	_, body = fetchPath(t, s, "GET", "/@api", 502)
	if body != "origin error" {
		t.Fatal("named route reachable directly")
	}
	for path, status := range map[string]int{"/fallback": 503, "/original": 504, "/override": 500} {
		_, body = fetchPath(t, s, "GET", path, status)
		if body != api {
			t.Fatal(path, body)
		}
	}
	_, body = fetchPath(t, s, "GET", "/local", 502)
	if body == html || body == api {
		t.Fatal("location should replace inherited error pages")
	}
	_, body = fetchPath(t, s, "GET", "/fixed", 502)
	if body != "literal" {
		t.Fatal(body)
	}

	up.Close()
	for _, method := range []string{"GET", "POST", "HEAD"} {
		h, body = fetchPath(t, s, method, "/api/write", 503)
		if method == "HEAD" && body != "" || method != "HEAD" && body != api ||
			h.Get("Content-Type") != "application/json; charset=utf-8" ||
			h.Get("Content-Length") != strconv.Itoa(len(api)) || h.Get("Retry-After") != "5" ||
			strings.Join(h.Values("Cache-Control"), ",") != "private, no-store" {
			t.Fatal(method, h, body)
		}
	}
	h, body = fetchPath(t, s, "GET", "/", 503)
	if h.Get("Content-Type") != "text/html; charset=utf-8" || body != html {
		t.Fatal(h, body)
	}
}

func TestNginxNamedErrorValidation(t *testing.T) {
	for _, fragment := range []string{
		"error_page 502 = @missing;",
		"error_page 502 = @up; location @up { proxy_pass http://app; }",
		"error_page 502 =200 @msg; location @msg { return 503 error; }",
		"error_page 502 @msg; location @msg { return 503 '$request_uri'; }",
		"error_page 502 @msg; location @msg { default_type application/javascript; return 503 'x'; }",
		"error_page 502 @msg; location @msg { error_page 503 @msg; return 503 'x'; }",
		"proxy_intercept_errors maybe;",
	} {
		plan, err := nginximport.ParseConfig("server {server_name app.local; location / {proxy_pass http://app;} "+fragment+"}", nginximport.ParseOptions{})
		if err != nil || len(plan.Candidates) != 1 || plan.Candidates[0].Supported {
			t.Error(fragment, plan, err)
		}
	}
	s := siteFor(t, "http://127.0.0.1:8080")
	s.Web = &model.WebConfig{HTTPPolicy: model.HTTPPolicy{ErrorPages: []model.ErrorPage{{Code: 502, Named: "@fixed"}}}}
	if err := ValidateSite(s); err == nil {
		t.Fatal("accepted missing target")
	}
	s.Routes = []model.PathRoute{{Path: "@fixed", Status: 503, StatusContentType: "text/plain", StatusBody: "fixed"}}
	if err := ValidateSite(s); err != nil {
		t.Fatal(err)
	}
	for _, typ := range []string{"text/html\r\nBogus: true", "text/html; charset=iso-8859-1", "application/xml"} {
		s.Routes[0].StatusContentType = typ
		if err := ValidateSite(s); err == nil {
			t.Fatal(typ)
		}
	}
}
