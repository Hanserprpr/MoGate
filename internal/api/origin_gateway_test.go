package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Exercise the same preview, apply, policy, and proxy paths as the console.
func TestOriginHeaderRemovalAndExact308(t *testing.T) {
	f := setup(t)
	var calls atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		if len(r.Header.Values("X-Origin-Verify")) != 0 || len(r.Trailer.Values("X-Origin-Verify")) != 0 {
			t.Error("origin verification header reached backend")
		}
		fmt.Fprintf(w, "%s|%s|%s|%s", r.Method, r.URL.RequestURI(), r.Header.Get("X-Keep"), body)
	}))
	defer backend.Close()
	port := freePort(t)
	conf := fmt.Sprintf(`server {
        listen %d;
        server_name api.test;
        location /api/ {
            proxy_set_header X-Origin-Verify "";
            proxy_pass %s/;
        }
        location = /api { return 308 /api/; }
    }`, port, backend.URL)
	raw, _ := json.Marshal(map[string]any{"config": conf, "default_mode": "protect"})
	plan := f.call("POST", nginxPreviewPath, string(raw), 200)
	candidate := plan["candidates"].([]any)[0].(map[string]any)
	if candidate["supported"] != true || candidate["recommended"] != true {
		t.Fatal(candidate["warnings"])
	}
	site := candidate["site"].(map[string]any)
	site["enabled"] = true
	batch, _ := json.Marshal(map[string]any{"sites": []any{site}})
	result := f.call("POST", nginxApplyPath, string(batch), 200)
	id := result["items"].([]any)[0].(map[string]any)["id"].(string)
	saved, err := f.s.Store.Site(id)
	if err != nil || len(saved.Routes) != 2 || saved.Routes[0].Policy == nil || len(saved.Routes[0].Policy.RequestHeaders) != 1 ||
		saved.Routes[0].Policy.RequestHeaders[0].Op != "remove" || saved.Routes[1].Redirect == nil || saved.Routes[1].Redirect.Code != 308 {
		t.Fatal("import lost policy or redirect", err)
	}
	f.call("POST", "/rules/custom", fmt.Sprintf(`{"name":"verify edge","site_id":%q,"action":"block","conditions":[{"field":"header","key":"X-Origin-Verify","operator":"neq","value":"test-edge"}]}`, id), 200)
	client := http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	send := func(path string, allowed bool, code int) (string, string) {
		t.Helper()
		req, err := http.NewRequest("POST", fmt.Sprintf("http://127.0.0.1:%d%s", port, path), strings.NewReader(`{"ok":true}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "api.test"
		req.Header.Set("Content-Type", "application/json")
		if allowed {
			req.Header.Add("x-origin-verify", "test-edge")
			req.Header.Add("X-ORIGIN-VERIFY", "test-edge")
		}
		req.Header.Set("X-Keep", "yes")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != code {
			t.Fatalf("%s: status %d, want %d (%v), engine %s rule %s", path, resp.StatusCode, code, err, resp.Header.Get("X-MoGate-Engine"), resp.Header.Get("X-MoGate-Rule-ID"))
		}
		return resp.Header.Get("Location"), string(body)
	}
	send("/api/", false, 403)
	send("/api", false, 403)
	location, _ := send("/api?old=1", true, 308)
	if location != "/api/" || calls.Load() != 0 {
		t.Fatalf("location %q, upstream calls %d", location, calls.Load())
	}
	client.CheckRedirect = nil // Follow the real 308 and replay the original POST body.
	_, body := send("/api?old=1", true, 200)
	if body != `POST|/|yes|{"ok":true}` {
		t.Fatal(body)
	}
	_, body = send("/api/list?q=a%2Bb", true, 200)
	if body != `POST|/list?q=a%2Bb|yes|{"ok":true}` || calls.Load() != 2 {
		t.Fatal(body, calls.Load())
	}
}

func TestOriginGatewayValidation(t *testing.T) {
	f := setup(t)
	for _, bad := range []string{
		`{"routes":[{"path":"/api/","auto_slash_code":308,"upstreams":[{"url":"http://localhost:9000"}]}]}`,
		`{"routes":[{"path":"/api/","auto_slash":true,"auto_slash_code":200,"upstreams":[{"url":"http://localhost:9000"}]}]}`,
		`{"web":{"request_headers":[{"op":"remove","name":"X-Forwarded-For"}]}}`,
		`{"web":{"request_headers":[{"op":"remove","name":"X-Drop","value":"unused"}]}}`,
		`{"web":{"request_headers":[{"op":"set","name":"x-origin-verify","value":"fixed"}]}}`,
	} {
		f.call("PUT", "/sites/site-1", bad, 400)
	}
}
