package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRouteHotReloadAndBackup(t *testing.T) {
	f := setup(t)
	const endpoint = "/sites/site-1"
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("local frontend"), 0600); err != nil {
		t.Fatal(err)
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.URL.RequestURI())
	}))
	defer origin.Close()
	body := fmt.Sprintf(`{"upstreams":[],"routes":[{"path":"/","root":%q,"spa":true},{"path":"/api/","upstreams":[{"url":%q}],"strip_prefix":true}]}`, root, origin.URL+"/v1/")
	site := f.call("PUT", endpoint, body, 200)
	check := func() {
		t.Helper()
		saved, err := f.s.Store.Site("site-1")
		if err != nil || saved.Upstream != "" || len(saved.Upstreams) != 0 || len(saved.Routes) != 2 {
			t.Fatal("unexpected default or missing routes", err)
		}
		if got := f.probe("/dashboard", 200); got != "local frontend" {
			t.Fatal(got)
		}
		if got := f.probe("/api/orders?limit=2", 200); got != "/v1/orders?limit=2" {
			t.Fatal(got)
		}
	}
	if site["upstream"] != "" || len(site["routes"].([]any)) != 2 {
		t.Fatal("site response lost routes or retained default")
	}
	check()
	f.call("PUT", endpoint, `{"name":"renamed"}`, 200)
	f.call("PUT", endpoint, `{"routes":[{"path":"/","root":"relative"}]}`, 400)
	f.call("PUT", endpoint, `{"upstream":"https://example.org"}`, 400)
	check()
	backup := f.call("GET", backupExportPath, "", 200)
	f.call("PUT", endpoint, fmt.Sprintf(`{"routes":[],"upstream":%q}`, origin.URL), 200)
	if got := f.probe("/dashboard", 200); got != "/dashboard" {
		t.Fatal(got)
	}
	f.restore(backup, "replace", 200)
	check()
	backupSite(backup)["routes"].([]any)[0].(map[string]any)["root"] = "/"
	f.restore(backup, "merge", 400)
	check()
}

func TestOperatorPathRoutes(t *testing.T) {
	f := setup(t)
	const endpoint = "/sites/site-1"
	const private = `{"path":"/api/","upstreams":[{"url":"http://127.0.0.1:9000"}]}`
	const public = `{"path":"/api/","upstreams":[{"url":"https://origin.example.org"}]}`
	static := fmt.Sprintf(`{"path":"/","root":%q}`, t.TempDir())
	f.call("PUT", endpoint, `{"upstream":"","routes":[`+private+`]}`, 200)
	admin := f.token
	f.call("POST", "/system/users", `{"username":"ops","password":"ops-password","role":"operator"}`, 200)
	operator := f.call("POST", "/auth/login", `{"username":"ops","password":"ops-password"}`, 200)["token"].(string)
	f.token = operator
	f.call("PUT", endpoint, `{"name":"renamed"}`, 200)
	f.call("PUT", endpoint, `{"node_id":"*"}`, 403)
	f.call("PUT", endpoint, `{"upstream":"http://127.0.0.1:9000"}`, 403)
	for _, change := range []string{
		strings.Replace(private, "/api/", "/", 1),
		strings.Replace(private, "9000", "9001", 1),
		strings.Replace(private, `"path"`, `"strip_prefix":true,"path"`, 1),
		strings.Replace(private, `"path"`, `"auto_slash":true,"path"`, 1),
		static,
	} {
		f.call("PUT", endpoint, `{"routes":[`+change+`]}`, 403)
	}
	f.call("PUT", endpoint, `{"routes":[`+public+`]}`, 200)
	// A local slash redirect is a regular path option. Keep public proxy
	// imports available to operators while locking all existing private binds.
	plan := f.call("POST", nginxPreviewPath, `{"config":"server { server_name proxy.test; location /api/ { proxy_pass https://origin.example.org; } }"}`, 200)
	candidate := plan["candidates"].([]any)[0].(map[string]any)
	if candidate["recommended"] != true || candidate["supported"] != true {
		t.Fatal(candidate["warnings"])
	}
	route := candidate["site"].(map[string]any)["routes"].([]any)[0].(map[string]any)
	if route["auto_slash"] != true {
		t.Fatal(route)
	}
	f.call("PUT", endpoint, `{"routes":[`+strings.Replace(public, `"path"`, `"auto_slash":true,"path"`, 1)+`]}`, 200)
	for _, rule := range []string{private, static} {
		payload := `{"name":"test","domains":["test.example.org"],"listen_port":8080,"enabled":false,"routes":[` + rule + `]}`
		f.call("POST", "/sites", payload, 403)
		f.call("POST", nginxApplyPath, `{"sites":[`+payload+`]}`, 403)
	}
	for _, config := range []string{`server {server_name a.test; root /srv/web;}`, `server {server_name a.test; location /api/ {proxy_pass http://127.0.0.1:9000;} }`} {
		plan := f.call("POST", nginxPreviewPath, fmt.Sprintf(`{"config":%q}`, config), 200)
		candidate := plan["candidates"].([]any)[0].(map[string]any)
		if candidate["recommended"] != false || candidate["supported"] != false || !strings.Contains(fmt.Sprint(candidate["warnings"]), "运维员") {
			t.Fatal(candidate)
		}
	}

	f.token = admin
	f.call("PUT", endpoint, `{"routes":[`+static+","+private+`]}`, 200)
	f.token = operator
	f.call("PUT", endpoint, `{"name":"same routes"}`, 200)
	echo, err := json.Marshal(f.call("GET", "/sites", "", 200)["items"].([]any)[0])
	if err != nil {
		t.Fatal(err)
	}
	f.call("PUT", endpoint, string(echo), 200)
	f.call("PATCH", endpoint+"/mode", `{"mode":"observe"}`, 200)
	for _, body := range []string{
		`{"node_id":"*"}`, `{"domains":["*"]}`, `{"enabled":false}`, `{"listen_port":8091}`,
		`{"routes":[` + static + `]}`, `{"routes":[` + public + `]}`, `{"routes":[]}`,
		`{"routes":[{"path":"/","root":"/srv/other"},` + private + `]}`,
	} {
		f.call("PUT", endpoint, body, 403)
	}
	f.call("DELETE", endpoint, "", 403)
	f.token = admin
	f.call("DELETE", endpoint, "", 200)
}

func TestMixedNginxImportRoundTrip(t *testing.T) {
	f := setup(t)
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("imported app"), 0600); err != nil {
		t.Fatal(err)
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.URL.RequestURI())
	}))
	defer origin.Close()
	port := freePort(t)
	config := fmt.Sprintf(`server {
		listen %d; server_name demo.test;
		root "%s";
		location / { try_files $uri $uri/ /index.html; }
		location /api/ { proxy_pass %s/; }
	}`, port, root, origin.URL)
	plan := f.call("POST", nginxPreviewPath, fmt.Sprintf(`{"config":%q,"default_enabled":true}`, config), 200)
	candidate := plan["candidates"].([]any)[0].(map[string]any)
	if candidate["recommended"] != true {
		t.Fatal(candidate)
	}
	body, err := json.Marshal(map[string]any{"sites": []any{candidate["site"]}})
	if err != nil {
		t.Fatal(err)
	}
	result := f.call("POST", nginxApplyPath, string(body), 200)
	site := result["items"].([]any)[0].(map[string]any)
	if site["upstream"] != "" || len(site["routes"].([]any)) != 2 {
		t.Fatal("import collapsed paths into a default upstream")
	}
	imported := *f
	imported.url = fmt.Sprintf("http://127.0.0.1:%d", port)
	if got := imported.probe("/account", 200); got != "imported app" {
		t.Fatal(got)
	}
	if got := imported.probe("/api/hello?q=42", 200); got != "/hello?q=42" {
		t.Fatal(got)
	}
}
