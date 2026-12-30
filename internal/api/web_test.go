package api

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"mogate/internal/model"
)

func TestSiteCacheAndAccessLog(t *testing.T) {
	f := setup(t)
	var count atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/absent" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, count.Add(1))
	}))
	defer origin.Close()
	const endpoint = "/sites/site-1"
	body := fmt.Sprintf(`{"upstream":%q,"web":{"access_log":{"format":"$host $request_method $request_uri $status $body_bytes_sent $upstream_addr"},"cache":{"ttl":60,"max_mb":2},"modules":["request_id"]}}`, origin.URL)
	f.call("PUT", endpoint, body, 200)
	if f.probe("/a", 200) != "1" || f.probe("/a", 200) != "1" {
		t.Fatal("cache missed")
	}
	stats := f.call("GET", endpoint+"/runtime", "", 200)["cache"].(map[string]any)
	if stats["hits"] != float64(1) || stats["entries"] != float64(1) {
		t.Fatal(stats)
	}
	f.call("POST", endpoint+"/cache/clear", "{}", 200)
	if f.probe("/a", 200) != "2" {
		t.Fatal("cache not purged")
	}
	f.probe("/absent?token=private-value&page=1", 404)
	page := f.call("GET", endpoint+"/access-logs?status=404&q=absent", "", 200)
	all := page["items"].([]any)
	if len(all) != 1 || strings.Contains(fmt.Sprint(page), "private-value") || !strings.Contains(fmt.Sprint(page), "[redacted]") {
		t.Fatal(page)
	}
	line := all[0].(map[string]any)
	if line["status"] != float64(404) || !strings.Contains(fmt.Sprint(line["line"]), " 404 ") || line["sent"] == float64(0) {
		t.Fatal(line)
	}
	f.call("GET", endpoint+"/access-logs?limit=9000", "", 400)
	f.call("PUT", endpoint, `{"web":{"access_log":{"format":"$http_authorization"}}}`, 400)
	if !strings.Contains(fmt.Sprint(f.call("GET", "/sites/modules", "", 200)), "request_id") {
		t.Fatal("missing module")
	}
	backup := f.call("GET", backupExportPath, "", 200)
	f.call("PUT", endpoint, `{"clear_web":true}`, 200)
	f.restore(backup, "replace", 200)
	if f.probe("/a", 200) != "3" || f.probe("/a", 200) != "3" {
		t.Fatal("cache policy not restored")
	}
}

func TestAdvancedPermissionAndPrivateKey(t *testing.T) {
	f := setup(t)
	const endpoint = "/sites/site-1"
	app := httptest.NewTLSServer(http.NotFoundHandler())
	defer app.Close()
	cert := app.TLS.Certificates[0]
	der, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	update := fmt.Sprintf(`{"upstream":%q,"web":{"origin_tls":{"ca_pem":%q,"cert_pem":%q,"key_pem":%q}}}`, app.URL, certPEM, certPEM, key)
	site := f.call("PUT", endpoint, update, 200)
	backup := f.call("GET", backupExportPath, "", 200)
	for _, out := range []map[string]any{site, backup, f.call("GET", "/sites", "", 200)} {
		if strings.Contains(fmt.Sprint(out), "PRIVATE KEY") || !strings.Contains(fmt.Sprint(out), "key_pem_set:true") {
			t.Fatal("incorrect origin key redaction")
		}
	}
	public, _ := json.Marshal(site)
	f.call("PUT", endpoint, string(public), 200)
	f.restore(backup, "replace", 200)
	saved, err := f.s.Store.Site("site-1")
	if err != nil || saved.Web.OriginTLS.KeyPEM != key {
		t.Fatal("key lost on redacted restore")
	}
	for _, change := range []string{
		`{"upstream":"https://other.example"}`,
		`{"node_id":"*"}`,
		`{"routes":[{"path":"/new","upstreams":[{"url":"https://other.example"}]}]}`,
		fmt.Sprintf(`{"web":{"origin_tls":{"ca_pem":%q}}}`, certPEM+key),
		fmt.Sprintf(`{"web":{"origin_tls":{"cert_pem":%q,"key_pem":%q}}}`, certPEM+key, key),
		`{"web":{"request_headers":[{"name":"Authorization","value":"Bearer secret"}]}}`,
		`{"web":{"response_headers":[{"name":"Set-Cookie","value":"$http_cookie; token=secret"}]}}`,
	} {
		f.call("PUT", endpoint, change, 400)
	}
	f.call("PUT", endpoint, fmt.Sprintf(`{"upstream":%q}`, app.URL+"/another/path"), 200)
	f.call("POST", "/system/users", `{"username":"ops","password":"ops-password","role":"operator"}`, 200)
	f.token = f.call("POST", "/auth/login", `{"username":"ops","password":"ops-password"}`, 200)["token"].(string)
	f.call("PUT", endpoint, `{"name":"permitted"}`, 200)
	for _, bad := range []string{`{"clear_web":true}`, `{"web":{"auth":{"url":"http://127.0.0.1:8080"}}}`, `{"stream":{"protocol":"tcp","target":"localhost:8099"}}`, `{"upstream":"https://example.org"}`, `{"force_https":true}`, `{"lb_strategy":"sticky"}`, `{"health_check":{"path":"/other"}}`} {
		f.call("PUT", endpoint, bad, 403)
	}
	f.call("DELETE", endpoint, "", 403)
}

func TestStreamAPIReloadAndBackup(t *testing.T) {
	f := setup(t)
	port := freePort(t)
	payload := fmt.Sprintf(`{"name":"Local UDP","listen_port":%d,"stream":{"target":"127.0.0.1:8181","protocol":"udp","allowed_cidrs":["127.0.0.1"]}}`, port)
	item := f.call("POST", "/sites", payload, 200)
	if item["mode"] != "bypass" {
		t.Fatal(item)
	}
	endpoint := "/sites/" + item["id"].(string)
	f.call("GET", endpoint+"/runtime", "", 200)
	f.call("PATCH", endpoint+"/mode", `{"mode":"protect"}`, 400)
	f.call("POST", endpoint+"/cache/clear", "{}", 400)
	f.call("POST", "/sites", payload, 400)
	backup := f.call("GET", backupExportPath, "", 200)
	f.call("DELETE", endpoint, "", 200)
	f.restore(backup, "replace", 200)
	f.call("GET", endpoint+"/runtime", "", 200)
}

func TestGatewayGuideExamples(t *testing.T) {
	source, err := os.ReadFile("../../docs/WEB_GATEWAY.md")
	if err != nil {
		t.Fatal(err)
	}
	f := setup(t)
	const fence = "```"
	blocks := strings.Split(string(source), fence+"json\n")
	if len(blocks) < 2 {
		t.Fatal("gateway guide contains no examples")
	}
	for _, block := range blocks[1:] {
		raw, _, ok := strings.Cut(block, "\n"+fence)
		if !ok || !json.Valid([]byte(raw)) {
			t.Fatalf("invalid JSON example: %s", raw)
		}
		res := f.call("POST", "/sites", raw, 200)
		if res["enabled"] != false {
			t.Fatal("examples must never auto-enable listeners")
		}
		id := res["id"].(string)
		saved, err := f.s.Store.Site(id)
		if err != nil || saved.Enabled || saved.Name != res["name"] || (res["stream"] != nil) != (saved.Stream != nil) || (res["web"] != nil) != (saved.Web != nil) {
			t.Fatal("example not persisted", id, err)
		}
		f.call("PUT", "/sites/"+id, raw, 200)
	}
}

func TestGatewayFleetScopeAndRuntime(t *testing.T) {
	hub, agent := setup(t), setup(t)
	peer := joinPeer(hub, "web-edge")
	other := joinPeer(hub, "other-edge")
	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s %d", r.URL.RequestURI(), hits.Add(1))
	}))
	defer origin.Close()
	port := freePort(t)
	webSite := fmt.Sprintf(`{"node_id":%q,"name":"edge-http","domains":["*"],"listen_port":%d,"web":{"access_log":{},"modules":["request_id"]},"routes":[{"path":"/api/","strip_prefix":true,"upstreams":[{"url":%q}],"policy":{"cache":{"ttl":90}}}]}`, peer.NodeID, port, origin.URL+"/v1/")
	endpoint := "/sites/" + hub.call("POST", "/sites", webSite, 200)["id"].(string)
	udp := fmt.Sprintf(`{"node_id":%q,"name":"edge-udp","listen_port":%d,"enabled":false,"stream":{"protocol":"udp","target":"127.0.0.1:5353","allowed_cidrs":["127.0.0.1"]}}`, peer.NodeID, port)
	streamID := hub.call("POST", "/sites", udp, 200)["id"].(string)
	if hub.call("GET", endpoint+"/runtime", "", 200)["local"] != false {
		t.Fatal("remote runtime reported as local")
	}
	hub.call("POST", endpoint+"/cache/clear", "{}", 400)
	if logs := hub.call("GET", endpoint+"/access-logs?q=hello&status=200", "", 200); logs["remote"].(map[string]any)["state"] != "pending" || logs["items"] != nil {
		t.Fatal(logs)
	}
	otherSnap := fleetCall[model.FleetSnapshot](hub, other, "GET", "/fleet/snapshot", nil, 200)
	if len(otherSnap.Sites) != 0 {
		t.Fatal("another agent received private site configuration")
	}
	snap := fleetCall[model.FleetSnapshot](hub, peer, "GET", "/fleet/snapshot", nil, 200)
	if len(snap.Sites) != 2 {
		t.Fatal("incorrect fleet placement")
	}
	agent.s.SetFleetManaged(&model.FleetAgentConfig{NodeID: peer.NodeID, NodeName: peer.NodeName, NodeToken: peer.NodeToken, HubURL: "https://hub.example"})
	if err := agent.s.ApplyFleetSnapshot(snap); err != nil {
		t.Fatal(err)
	}
	stored, err := agent.s.Store.Site(streamID)
	if err != nil || stored.Stream == nil || stored.Stream.Protocol != "udp" || len(stored.Stream.AllowedCIDRs) != 1 {
		t.Fatal("missing stream config", err)
	}
	siteURL := fmt.Sprintf("http://127.0.0.1:%d/api/hello?q=1", port)
	for _, want := range []string{"MISS", "HIT"} {
		resp, err := http.Get(siteURL)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(body) != "/v1/hello?q=1 1" || resp.Header.Get("X-MoGate-Cache") != want || resp.Header.Get("X-Request-ID") == "" {
			t.Fatal(err, string(body), resp.Header)
		}
	}
	page := agent.call("GET", endpoint+"/access-logs", "", 200)
	if len(page["items"].([]any)) != 2 {
		t.Fatal(page)
	}
	// Reuse the actual proxy requests above: serve cache hits and logs only
	// through the agent that owns this website.
	hb := model.FleetHeartbeatRequest{RuntimeCapable: true, AppliedRevision: snap.Revision}
	if len(heartbeat(hub, other, hb).RuntimeQueries) != 0 {
		t.Fatal("unrelated node saw queries")
	}
	queries := heartbeat(hub, peer, hb).RuntimeQueries
	if len(queries) != 2 {
		t.Fatal(queries)
	}
	for _, q := range queries {
		report, err := agent.s.FleetRuntimeReport(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		fleetCall[any](hub, other, "POST", "/fleet/runtime", report, 400)
		fleetCall[any](hub, peer, "POST", "/fleet/runtime", report, 200)
		fleetCall[any](hub, peer, "POST", "/fleet/runtime", report, 409)
	}
	live := hub.call("GET", endpoint+"/runtime", "", 200)
	if live["local"] != false || live["remote"].(map[string]any)["state"] != "ready" ||
		live["cache"].(map[string]any)["hits"] != float64(1) || live["listeners"].([]any)[0].(map[string]any)["listening"] != true ||
		live["origins"].([]any)[0].(map[string]any)["path"] != "/api/" || live["limited"] != false {
		t.Fatal(live)
	}
	remote := hub.call("GET", endpoint+"/access-logs?q=hello&status=200", "", 200)
	if len(remote["items"].([]any)) != 2 || strings.Contains(fmt.Sprint(remote), "q=1") {
		t.Fatal(remote)
	}
	for _, q := range heartbeat(hub, peer, hb).RuntimeQueries {
		if q.Logs {
			t.Fatal("replayed log query")
		}
	}
	// Lists cannot leak the UA. Only the selected ID and row position may
	// return it, and even then the node must omit query parameters and lines.
	row := remote["items"].([]any)[0].(map[string]any)
	if row["user_agent"] != nil || row["detail_cursor"] == nil || row["ip"] != "127.0.0.1" {
		t.Fatal(row)
	}
	detail := fmt.Sprintf("%s/access-logs?detail_id=%s&cursor=%s", endpoint, row["id"], row["detail_cursor"])
	hub.call("GET", detail+"&limit=2", "", 400)
	hub.call("GET", endpoint+"/access-logs?detail_id=req-1", "", 400)
	hub.call("GET", detail+"&node_id="+other.NodeID, "", 400)
	if x := hub.call("GET", detail, "", 200); x["remote"].(map[string]any)["state"] != "pending" {
		t.Fatal(x)
	}
	for _, q := range heartbeat(hub, peer, hb).RuntimeQueries {
		if !q.Logs {
			continue
		}
		if q.Limit != 1 || q.DetailID != row["id"] || q.Cursor != row["detail_cursor"] {
			t.Fatal(q)
		}
		report, err := agent.s.FleetRuntimeReport(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		out := report.(runtimeReport)
		if len(out.Logs.Items) != 1 || out.Logs.Items[0].UserAgent == "" || strings.Contains(out.Logs.Items[0].URI, "?") {
			t.Fatal(out.Logs)
		}
		item := &out.Logs.Items[0]
		item.ID = "wrong"
		fleetCall[any](hub, peer, "POST", "/fleet/runtime", out, 400)
		item.ID = q.DetailID
		item.URI += "?private=1"
		item.Line = "private"
		fleetCall[any](hub, peer, "POST", "/fleet/runtime", out, 200)
	}
	result := hub.call("GET", detail, "", 200)
	got := result["items"].([]any)[0].(map[string]any)
	if got["id"] != row["id"] || got["ip"] != row["ip"] || got["user_agent"] != "Go-http-client/1.1" || strings.Contains(fmt.Sprint(result), "private") {
		t.Fatal(result)
	}
	// Query matching also uses sanitized values.
	hub.call("GET", endpoint+"/access-logs?q=q%3D1", "", 200)
	for _, q := range heartbeat(hub, peer, hb).RuntimeQueries {
		if !q.Logs {
			continue
		}
		report, err := agent.s.FleetRuntimeReport(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		fleetCall[any](hub, peer, "POST", "/fleet/runtime", report, 200)
	}
	if raw := hub.call("GET", endpoint+"/access-logs?q=q%3D1", "", 200); len(raw["items"].([]any)) != 0 {
		t.Fatal(raw)
	}
	before, _ := agent.s.Store.PolicyRevision()
	agent.call("POST", endpoint+"/cache/clear", "{}", 200)
	after, _ := agent.s.Store.PolicyRevision()
	if before != after || agent.call("GET", endpoint+"/runtime", "", 200)["cache"].(map[string]any)["entries"] != float64(0) {
		t.Fatal("local purge changed policies or did not clear cache")
	}
}
