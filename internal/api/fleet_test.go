package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mogate/internal/fleet"
	"mogate/internal/model"
)

type fleetPeer = model.FleetRegisterResponse

func fleetRequest(s *Server, n fleetPeer, method, path string, body []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "/api/v1"+path, bytes.NewReader(body))
	if n.NodeID != "" {
		r.Header.Set("X-MoGate-Node-ID", n.NodeID)
	}
	if n.NodeToken != "" {
		r.Header.Set("Authorization", "Bearer "+n.NodeToken)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func fleetCall[T any](f *fixture, n fleetPeer, method, path string, body any, status int) T {
	f.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		f.t.Fatal(err)
	}
	w := fleetRequest(f.s, n, method, path, raw)
	var env struct {
		Code    int
		Message string
		Data    T
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil || w.Code != status ||
		status == 200 && (env.Code != 0 || env.Message != "ok") || status != 200 && env.Code != status {
		f.t.Fatalf("%s %s: got %d, want %d, message %q, decode %v", method, path, w.Code, status, env.Message, err)
	}
	return env.Data
}

func joinPeer(f *fixture, name string) fleetPeer {
	f.t.Helper()
	tok := f.call("POST", "/fleet/tokens", "{}", 200)
	return fleetCall[fleetPeer](f, fleetPeer{}, "POST", "/fleet/register",
		model.FleetRegisterRequest{Token: tok["token"].(string), Name: name, Group: "test"}, 200)
}

func heartbeat(f *fixture, node fleetPeer, req model.FleetHeartbeatRequest) model.FleetHeartbeatResponse {
	f.t.Helper()
	return fleetCall[model.FleetHeartbeatResponse](f, node, "POST", "/fleet/heartbeat", req, 200)
}

func TestFleetRegistrationAuthAndAudit(t *testing.T) {
	f := setup(t)
	pin := strings.Repeat("a", 64)
	f.s.SetHubCertPin(pin)
	f.call("POST", "/fleet/tokens", `{"ttl_minutes":1441}`, 400)
	f.call("POST", "/fleet/tokens", `{"ttl_minutes":-1}`, 400)
	tok := f.call("POST", "/fleet/tokens", `{"name_hint":"edge 'one'","group":"east"}`, 200)
	secret := tok["token"].(string)
	exp, err := time.Parse(time.RFC3339Nano, tok["expires_at"].(string))
	if err != nil || time.Until(exp) < 14*time.Minute || time.Until(exp) > 15*time.Minute ||
		tok["hub_cert_pin"] != pin || !strings.Contains(tok["command"].(string), "fleet join --hub ") ||
		!strings.Contains(tok["command"].(string), secret) || !strings.Contains(tok["command"].(string), pin) {
		t.Fatal("unexpected token expiry, pin or command")
	}
	body := model.FleetRegisterRequest{Token: secret}
	n := fleetCall[fleetPeer](f, fleetPeer{}, "POST", "/fleet/register", body, 200)
	raw, err := hex.DecodeString(n.NodeToken)
	if err != nil || len(raw) != 32 || !strings.HasPrefix(n.NodeID, "node-") || n.NodeName != "edge 'one'" {
		t.Fatal("invalid node credentials or missing name hint")
	}
	if node, err := f.s.Store.AuthenticateFleetNode(n.NodeID, fmt.Sprintf("%x", sha256.Sum256([]byte(n.NodeToken)))); err != nil || node.Group != "east" {
		t.Fatal("node token hash or group mismatch", err)
	}
	fleetCall[any](f, fleetPeer{}, "POST", "/fleet/register", body, 401)
	f.call("DELETE", "/fleet/tokens/"+tok["id"].(string), "", 404)
	expired := model.FleetJoinToken{ID: "expired", TokenHash: fleetHash([]byte("past")), ExpiresAt: time.Now().Add(-time.Minute)}
	if err := f.s.Store.CreateFleetJoinToken(expired); err != nil {
		t.Fatal(err)
	}
	fleetCall[any](f, fleetPeer{}, "POST", "/fleet/register", model.FleetRegisterRequest{Token: "past"}, 401)
	revoked := f.call("POST", "/fleet/tokens", `{"ttl_minutes":1440}`, 200)
	f.call("DELETE", "/fleet/tokens/"+revoked["id"].(string), "", 200)
	fleetCall[any](f, fleetPeer{}, "POST", "/fleet/register", model.FleetRegisterRequest{Token: revoked["token"].(string)}, 401)
	for _, path := range []string{"/sites", "/system/settings", "/fleet/nodes", "/fleet/tokens"} {
		fleetCall[any](f, n, "GET", path, nil, 401)
	}
	for _, wrong := range []fleetPeer{{NodeID: n.NodeID, NodeToken: f.token}, {NodeID: n.NodeID, NodeToken: secret}, {NodeToken: n.NodeToken}, {NodeID: "other", NodeToken: n.NodeToken}} {
		fleetCall[any](f, wrong, "POST", "/fleet/heartbeat", model.FleetHeartbeatRequest{}, 401)
		fleetCall[any](f, wrong, "GET", "/fleet/snapshot", nil, 401)
		fleetCall[any](f, wrong, "POST", "/fleet/events", model.FleetEventsRequest{}, 401)
	}
	path := "/fleet/nodes/" + n.NodeID
	f.call("PUT", path, `{"name":"Renamed","group":"west"}`, 200)
	f.call("POST", path+"/sync", "", 200)
	hb := model.FleetHeartbeatRequest{AppliedRevision: n.PolicyRevision, QPS: 12, BlockedPS: 2, MemoryRSSMB: 64, LastError: "retry"}
	if !heartbeat(f, n, hb).SyncRequired || heartbeat(f, n, hb).SyncRequired {
		t.Fatal("manual sync must be delivered once at current revision")
	}
	list := f.call("GET", "/fleet/nodes", "", 200)
	summary := list["summary"].(map[string]any)
	if summary["error_nodes"] != float64(1) || summary["total_qps"] != float64(12) || list["hub_cert_pin"] != pin {
		t.Fatal(summary)
	}
	if _, err := f.s.Store.UpdateFleetNodeHeartbeat(n.NodeID, "127.0.0.1", hb, time.Now().Add(-46*time.Second)); err != nil {
		t.Fatal(err)
	}
	summary = f.call("GET", "/fleet/nodes", "", 200)["summary"].(map[string]any)
	if summary["offline_nodes"] != float64(1) || summary["total_qps"] != float64(0) {
		t.Fatal(summary)
	}
	f.call("DELETE", path, "", 200)
	fleetCall[any](f, n, "GET", "/fleet/snapshot", nil, 401)
	audit := f.call("GET", "/system/audit?page_size=100", "", 200)
	out, _ := json.Marshal([]any{list, audit, f.call("GET", "/fleet/tokens", "", 200)})
	for _, key := range []string{secret, n.NodeToken, fleetHash([]byte(secret)), fleetHash([]byte(n.NodeToken))} {
		if bytes.Contains(out, []byte(key)) {
			t.Fatal("fleet credential leaked")
		}
	}
	for _, action := range []string{"fleet.token.create", "fleet.token.delete", "fleet.node.join", "fleet.node.update", "fleet.node.sync", "fleet.node.delete"} {
		if !bytes.Contains(out, []byte(action)) {
			t.Error("missing audit", action)
		}
	}
}

func TestFleetRolesAndAtomicJoin(t *testing.T) {
	f := setup(t)
	tok := f.call("POST", "/fleet/tokens", "{}", 200)
	body, _ := json.Marshal(model.FleetRegisterRequest{Token: tok["token"].(string), Name: "racer", Group: "test"})
	var wg sync.WaitGroup
	var joined atomic.Int32
	for range 8 {
		wg.Go(func() {
			switch got := fleetRequest(f.s, fleetPeer{}, "POST", "/fleet/register", body).Code; got {
			case 200:
				joined.Add(1)
			case 401:
			default:
				t.Errorf("concurrent join: %d", got)
			}
		})
	}
	wg.Wait()
	if joined.Load() != 1 {
		t.Fatal("join count", joined.Load())
	}
	admin := f.token
	for _, role := range []string{"operator", "auditor"} {
		f.token = admin
		f.call("POST", "/system/users", fmt.Sprintf(`{"username":%q,"role":%q,"password":"sample-pass"}`, role, role), 200)
		f.token = f.call("POST", "/auth/login", fmt.Sprintf(`{"username":%q,"password":"sample-pass"}`, role), 200)["token"].(string)
		list := f.call("GET", "/fleet/nodes", "", 200)
		path := "/fleet/nodes/" + list["items"].([]any)[0].(map[string]any)["id"].(string)
		f.call("GET", "/fleet/tokens", "", 403)
		f.call("POST", "/fleet/tokens", "{}", 403)
		f.call("DELETE", "/fleet/tokens/id", "", 403)
		f.call("PUT", path, "{}", 403)
		f.call("DELETE", path, "", 403)
		f.call("POST", path+"/sync", "", map[string]int{"operator": 200, "auditor": 403}[role])
	}
}

func TestFleetSnapshotOwnershipAndApply(t *testing.T) {
	hub, agent := setup(t), setup(t)
	a, b := joinPeer(hub, "edge-a"), joinPeer(hub, "edge-b")
	rev, _ := hub.s.Store.PolicyRevision()
	hub.call("PUT", "/sites/site-1", `{"node_id":"missing"}`, 400)
	hub.call("POST", "/events/stream/ticket", "", 200)
	if got, _ := hub.s.Store.PolicyRevision(); got != rev {
		t.Fatal("failed mutation or stream ticket bumped revision")
	}
	hub.call("PUT", "/sites/site-1", `{"node_id":"*"}`, 200)
	if got, _ := hub.s.Store.PolicyRevision(); got != rev+1 {
		t.Fatal("site edit did not advance revision")
	}
	// An already occupied port would make a hub bind fail, including on reload.
	reserved, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer reserved.Close()
	port := reserved.Addr().(*net.TCPAddr).Port
	create := fmt.Sprintf(`{"node_id":%q,"name":"only A","domains":["*"],"listen_port":%d,"upstream":"http://127.0.0.1:9001"}`, a.NodeID, port)
	id := hub.call("POST", "/sites", create, 200)["id"].(string)
	if err := hub.s.Reload(); err != nil {
		t.Fatal(err)
	}
	hub.probe("/shared", 200)
	if active, _ := hub.s.FleetSnapshotMetrics(); active != 1 {
		t.Fatal(active)
	}
	hub.call("PUT", "/system/settings", `{"block_page_title":"from hub","max_conns_per_ip":741,"prometheus_token":"hub-private"}`, 200)
	for _, kind := range []string{"blacklist", "whitelist"} {
		hub.call("POST", "/rules/ip", fmt.Sprintf(`{"confirm_permanent":true,"list_type":%q,"ip_cidr":"198.51.100.6","site_id":%q}`, kind, id), 200)
	}
	hub.call("POST", "/rules/ip", `{"list_type":"whitelist","ip_cidr":"192.0.2.88"}`, 200)
	hub.call("POST", "/rules/custom", fmt.Sprintf(`{"name":"edge-only","site_id":%q,"conditions":[{"field":"uri","operator":"prefix","value":"/edge"}]}`, id), 200)
	hub.call("PUT", "/rules/presets/discourse", fmt.Sprintf(`{"enabled":true,"site_id":%q}`, id), 200)
	snapshot := func(n fleetPeer) model.FleetSnapshot {
		t.Helper()
		snap := fleetCall[model.FleetSnapshot](hub, n, "GET", "/fleet/snapshot", nil, 200)
		sum := snap.SHA256
		snap.SHA256 = ""
		raw, err := json.Marshal(snap)
		if err != nil || sum != fmt.Sprintf("%x", sha256.Sum256(raw)) || snap.NodeID != n.NodeID || bytes.Contains(raw, []byte("hub-private")) {
			t.Fatal("snapshot digest, identity or settings isolation")
		}
		snap.SHA256 = sum
		for _, site := range snap.Sites {
			if site.NodeID != "" {
				t.Fatal("agent site still has placement")
			}
		}
		return snap
	}
	sa, sb := snapshot(a), snapshot(b)
	for _, snap := range []model.FleetSnapshot{sa, sb} {
		found := false
		for _, preset := range snap.Presets {
			if preset.ID == model.DiscoursePreset {
				if !preset.Enabled || preset.SiteID != id {
					t.Fatal("incorrect forum binding")
				}
				found = true
			}
		}
		if found != (snap.NodeID == a.NodeID) {
			t.Fatal("incorrect Discourse preset placement")
		}
	}
	if len(sa.Sites) != 2 || len(sb.Sites) != 1 || sb.Sites[0].ID != "site-1" || len(sa.CustomRules) != len(sb.CustomRules)+1 {
		t.Fatal("wrong site or custom rule scopes")
	}
	if len(sa.IPRules) != 3 || len(sb.IPRules) != 2 || sa.IPRules[0].SiteID != id || sb.IPRules[0].SiteID != "" ||
		sb.IPRules[0].ListType != "blacklist" || sb.IPRules[1].IPCIDR != "192.0.2.88" {
		t.Fatal(sa.IPRules, sb.IPRules)
	}
	// Move the shared site back to the hub so both fixtures can listen on this host.
	hub.call("PUT", "/sites/site-1", `{"node_id":"local"}`, 200)
	if err := reserved.Close(); err != nil {
		t.Fatal(err)
	}
	sa = snapshot(a)
	if len(sa.Sites) != 1 || sa.Sites[0].ID != id || len(snapshot(b).Sites) != 0 {
		t.Fatal("local site leaked into snapshot")
	}
	agent.call("PUT", "/system/settings", `{"admin_allow_ips":["192.0.2.0/24"],"alert_webhook_url":"https://agent.invalid/notify","prometheus_enabled":true,"prometheus_token":"agent-key","digest_hour":7,"log_retention_days":13,"cluster":{"node_id":"agent-local"}}`, 200)
	before, err := agent.s.Store.Settings()
	if err != nil {
		t.Fatal(err)
	}
	cfg := model.FleetAgentConfig{HubURL: "https://hub.example", NodeID: a.NodeID, NodeName: a.NodeName, NodeToken: a.NodeToken}
	agent.s.SetFleetManaged(&cfg)
	if err := agent.s.ApplyFleetSnapshot(sa); err != nil {
		t.Fatal(err)
	}
	after, err := agent.s.Store.Settings()
	if err != nil || !reflect.DeepEqual(after.AdminAllowIPs, before.AdminAllowIPs) || after.AlertWebhookURL != before.AlertWebhookURL ||
		after.PrometheusToken != "agent-key" || after.Cluster != before.Cluster || after.DigestHour != 7 || after.LogRetentionDays != 13 ||
		after.BlockPageTitle != "from hub" || after.MaxConnsPerIP != 741 || !reflect.DeepEqual(fleetSettings(after), sa.Settings) {
		t.Fatal("agent settings merge failed", err)
	}
	if count, stats := agent.s.FleetSnapshotMetrics(); count != 1 || stats != agent.s.proxy.DLPStats() {
		t.Fatal(count, stats)
	}
	if err := agent.s.Reload(); err != nil {
		t.Fatal(err)
	}
	if stored, err := agent.s.Store.Site(id); err != nil || stored.NodeID != "" {
		t.Fatal("site did not persist", err)
	}
	conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	sa.Settings.BlockPageTitle = "tampered"
	if err := agent.s.ApplyFleetSnapshot(sa); err == nil {
		t.Fatal("accepted bad digest")
	}
	sa.SHA256 = ""
	sa.Sites[0].ListenPort = hub.port
	if err := agent.s.ApplyFleetSnapshot(sa); err == nil {
		t.Fatal("accepted occupied port")
	}
	if stored, _ := agent.s.Store.Settings(); stored.BlockPageTitle != "from hub" {
		t.Fatal("failed config persisted")
	}
	for _, path := range []string{"/health", "/auth/me", "/system/health", "/events", "/dashboard/overview", "/sites"} {
		agent.call("GET", path, "", 200)
	}
	list := agent.call("GET", "/fleet/nodes", "", 200)
	summary := list["summary"].(map[string]any)
	if summary["mode"] != "agent" || summary["hub_url"] != cfg.HubURL || summary["node_id"] != cfg.NodeID || summary["node_name"] != cfg.NodeName || strings.Contains(fmt.Sprint(list), a.NodeToken) {
		t.Fatal("incorrect agent summary")
	}
	agent.call("POST", "/events/stream/ticket", "", 200)
	for _, op := range []string{"POST /sites", "PATCH /sites/x/mode", "POST /rules/ip", "PUT /system/settings", "POST /system/backup/import", "POST /fleet/tokens", "DELETE /fleet/tokens/x", "PUT /fleet/nodes/x", "DELETE /fleet/nodes/x", "POST /events/x/ban-ip", "PUT /engines/semantic", "POST /emergency/enable"} {
		method, path, _ := strings.Cut(op, " ")
		agent.call(method, path, "{}", 403)
	}
}

func TestFleetJoinCommand(t *testing.T) {
	f := setup(t)
	pin := strings.Repeat("ab", 32)
	f.s.SetHubCertPin(pin)
	tok := f.call("POST", "/fleet/tokens", `{"name_hint":"edge 'one' $(echo bad)","group":"--east; $HOME"}`, 200)
	command := tok["command"].(string)
	if !strings.Contains(command, "/usr/local/bin/mogate-ctl") || strings.Contains(command, "\n") {
		t.Fatal("expected a single command using the installed CLI path")
	}
	for _, tc := range []struct {
		mode, uid, actions string
		ok                 bool
	}{
		{"fresh", "1000", "download sudo install join restart", true},
		{"root", "0", "download install join restart", true},
		{"installed", "0", "join restart", true},
		{"partial", "0", "download", false},
		{"empty", "0", "download", false},
		{"failed", "0", "download install", false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, body string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0700); err != nil {
					t.Fatal(err)
				}
			}
			write("id", "#!/bin/sh\necho "+tc.uid+"\n")
			write("sudo", `#!/bin/sh
echo sudo >> actions
if [ "$1" = -- ]; then shift; fi
exec "$@"
`)
			write("curl", `#!/bin/sh
echo download >> actions
case "$*" in *"https://raw.githubusercontent.com/Hanserprpr/MoGate/v$VERSION/deploy/install.sh") ;; *) exit 2 ;; esac
if [ "$MODE" = empty ]; then exit 0; fi
cat installer
if [ "$MODE" = partial ]; then exit 22; fi
`)
			write("installer", `echo install >> actions
[[ " $* " == *" --non-interactive "* && " $* " == *" --no-demo-site "* && " $* " == *" --version v$VERSION "* ]] || exit 2
cp cli mogate-ctl
if [[ $MODE == failed ]]; then exit 1; fi
`)
			// Exercise the real argument parser without touching the system service.
			write("cli", `#!/usr/bin/env bash
source "$CTL_SOURCE"
configure() {
    echo join >> actions
    printf '%s\n' "$@" > args
    cat > token
}
service_action() { echo "$1" >> actions; }
[[ $1 == fleet ]] || exit 2
shift
fleet_cmd "$@"
`)
			if tc.mode == "installed" {
				if err := os.Rename(filepath.Join(dir, "cli"), filepath.Join(dir, "mogate-ctl")); err != nil {
					t.Fatal(err)
				}
			}
			source, err := filepath.Abs("../../deploy/mogate-ctl")
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("sh", "-c", strings.ReplaceAll(command, "/usr/local/bin/mogate-ctl", "./mogate-ctl"))
			cmd.Dir = dir
			cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", "MODE=" + tc.mode, "CTL_SOURCE=" + source, "VERSION=" + model.Version}
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.ok || strings.Contains(string(out), tok["token"].(string)) {
				t.Fatalf("unexpected command status or leaked token: %v", err)
			}
			read := func(name string) string {
				t.Helper()
				data, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil {
					t.Fatal(err)
				}
				return strings.TrimSpace(string(data))
			}
			if got := strings.ReplaceAll(read("actions"), "\n", " "); got != tc.actions {
				t.Fatalf("actions = %q, want %q", got, tc.actions)
			}
			want := []string{"-fleet-join", "-fleet-hub", "https://example.com", "-fleet-token-stdin",
				"-fleet-pin", pin, "-fleet-name", "edge 'one' $(echo bad)", "-fleet-group", "--east; $HOME"}
			if tc.ok && (read("args") != strings.Join(want, "\n") || read("token") != tok["token"]) {
				t.Fatal("CLI received incorrect arguments or token")
			}
		})
	}
}

func TestFleetClientJoinTLS(t *testing.T) {
	f := setup(t)
	server := httptest.NewTLSServer(f.s)
	defer server.Close()
	pin := fmt.Sprintf("%x", sha256.Sum256(server.Certificate().Raw))
	f.s.SetHubCertPin(pin)
	tok := f.call("POST", "/fleet/tokens", "{}", 200)
	cfg, err := fleet.Join(t.Context(), t.TempDir(), server.URL, tok["token"].(string), pin, "TLS peer", "west", "test", "test")
	if err != nil || cfg.NodeName != "TLS peer" {
		t.Fatal("client join", err)
	}
	if _, err := f.s.Store.AuthenticateFleetNode(cfg.NodeID, fleetHash([]byte(cfg.NodeToken))); err != nil {
		t.Fatal(err)
	}
}

func TestFleetEventIngestAndFiltering(t *testing.T) {
	f := setup(t)
	a, b := joinPeer(f, "alpha"), joinPeer(f, "beta")
	f.call("PUT", "/fleet/nodes/"+a.NodeID, `{"name":"edge-live","group":"test"}`, 200)
	messages := make(chan string, 2)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p struct{ Message string }
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Error(err)
		}
		messages <- p.Message
	}))
	defer hook.Close()
	f.call("PUT", "/system/settings", fmt.Sprintf(`{"alert_enabled":true,"alert_on_attack":true,"alert_webhook_url":%q}`, hook.URL), 200)
	var forwarded atomic.Int32
	f.s.OnEvent = func(model.AttackEvent) { forwarded.Add(1) }
	read := f.stream()
	e := model.AttackEvent{NodeID: b.NodeID, NodeName: "forged", SiteID: "site-1", ClientIP: "198.51.100.82", Engine: "custom", AttackType: "test", Action: "blocked", URI: "/fleet", RuleMsg: strings.Repeat("字", 2048)}
	second := e
	second.ClientIP, second.Action = "192.0.2.17", "observed"
	batch := model.FleetEventsRequest{Events: []model.AttackEvent{e, second}}
	if got := fleetCall[map[string]int](f, a, "POST", "/fleet/events", batch, 200); got["accepted"] != 2 {
		t.Fatal(got)
	}
	event := read()
	if event.NodeID != a.NodeID || event.NodeName != "edge-live" || event.ID == "" || len(event.RuleMsg) > 2048 || forwarded.Load() != 0 {
		t.Fatal("missing identity, oversized event or event forwarded back")
	}
	select {
	case msg := <-messages:
		if !strings.Contains(msg, "节点 edge-live") || strings.Contains(msg, "forged") {
			t.Fatal(msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no fleet webhook")
	}
	waitForAlerts(t, &f.s.alerts)
	for _, id := range []string{a.NodeID, b.NodeID, "local"} {
		want := float64(0)
		if id == a.NodeID {
			want = 2
		}
		page := f.call("GET", "/events?node_id="+id, "", 200)
		overview := f.call("GET", "/dashboard/overview?node_id="+id, "", 200)
		if page["total"] != want || overview["kpi"].(map[string]any)["unique_attack_ips"] != want {
			t.Fatal("wrong event scope", id, page["total"], overview["kpi"])
		}
	}
	if got, err := f.s.Store.Event(event.ID); err != nil || got.NodeID != a.NodeID || got.NodeName != "edge-live" {
		t.Fatal(err)
	}
	fleetCall[any](f, a, "POST", "/fleet/events", model.FleetEventsRequest{Events: make([]model.AttackEvent, 201)}, 400)
	oversize := model.AttackEvent{URI: strings.Repeat("a", 1<<20)}
	fleetCall[any](f, a, "POST", "/fleet/events", model.FleetEventsRequest{Events: []model.AttackEvent{oversize}}, 400)
	f.s.Publish(model.AttackEvent{SelfTest: true})
	f.s.Publish(model.AttackEvent{ID: "local-event"})
	if forwarded.Load() != 1 {
		t.Fatal("local callback count", forwarded.Load())
	}
}

func TestFleetDynamicBans(t *testing.T) {
	f := setup(t)
	a, b := joinPeer(f, "alpha"), joinPeer(f, "beta")
	until := time.Now().UTC().Add(time.Hour)
	const ip = "192.0.2.10"
	report := model.FleetHeartbeatRequest{DynamicBans: []model.FleetBan{
		{IPCIDR: ip, Source: "vibeguard", NodeID: "fake", ExpiresAt: until},
		{IPCIDR: "::ffff:192.0.2.10/128", ExpiresAt: until.Add(-time.Minute)},
		{IPCIDR: "192.0.2.77", ExpiresAt: time.Now().Add(-time.Minute)},
		{IPCIDR: "bad", ExpiresAt: until},
		{IPCIDR: "198.51.100.13/24", ExpiresAt: until},
	}}
	first := heartbeat(f, a, report)
	if !first.GlobalBansChanged || len(first.GlobalBans) != 2 || first.GlobalBans[0].IPCIDR != ip ||
		first.GlobalBans[0].NodeID != a.NodeID || !first.GlobalBans[0].ExpiresAt.Equal(until) || first.GlobalBans[1].IPCIDR != "198.51.100.0/24" {
		t.Fatal(first)
	}
	raw, _ := json.Marshal(first.GlobalBans)
	if first.BansHash != fmt.Sprintf("%x", sha256.Sum256(raw)) {
		t.Fatal("noncanonical bans hash")
	}
	inspect := func(addr string) model.Verdict {
		return f.s.pipeline.Inspect(model.Site{ID: "site-1", Mode: "protect"}, httptest.NewRequest("GET", "/", nil), addr)
	}
	if got := inspect(ip); got.Action != "block" || got.RuleID != "fleet-"+ip {
		t.Fatal(got)
	}
	if got := inspect("198.51.100.99"); got.Action != "block" {
		t.Fatal(got)
	}
	other := heartbeat(f, b, model.FleetHeartbeatRequest{})
	if other.BansHash != first.BansHash || !reflect.DeepEqual(other.GlobalBans, first.GlobalBans) {
		t.Fatal(other)
	}
	known := model.FleetHeartbeatRequest{KnownBansHash: first.BansHash}
	if got := heartbeat(f, b, known); got.GlobalBansChanged || got.GlobalBans != nil {
		t.Fatal("redundant ban payload", got)
	}
	// Manual allows precede a shared ban without removing it from other nodes.
	f.call("POST", "/rules/ip", `{"ip_cidr":"198.51.100.99","list_type":"whitelist"}`, 200)
	if got := inspect("198.51.100.99"); got.Action != "allow" {
		t.Fatal(got)
	}
	rule := f.call("POST", "/rules/ip", `{"confirm_permanent":true,"ip_cidr":"192.0.2.10/32","list_type":"blacklist"}`, 200)
	f.call("DELETE", "/rules/ip/"+rule["id"].(string), "", 200)
	heartbeat(f, a, report)
	if got := inspect(ip); got.Action == "block" {
		t.Fatal("stale report revived a cleared ban", got)
	}
	cleared := heartbeat(f, b, known)
	if !cleared.GlobalBansChanged || len(cleared.GlobalBans) != 1 {
		t.Fatal(cleared)
	}
	f.call("DELETE", "/fleet/nodes/"+a.NodeID, "", 200)
	empty := heartbeat(f, b, model.FleetHeartbeatRequest{KnownBansHash: cleared.BansHash})
	if !empty.GlobalBansChanged || len(empty.GlobalBans) != 0 || empty.BansHash != fleetHash([]byte("[]")) || inspect("198.51.100.100").Action == "block" {
		t.Fatal("deleted node bans survived", empty)
	}
	fleetCall[any](f, a, "POST", "/fleet/heartbeat", report, 401)
	// A local adaptive decision must reach other sites before the next heartbeat.
	site := model.Site{ID: "vibe", Mode: "protect", VibeGuard: model.DefaultVibeGuard()}
	site.VibeGuard.Enabled = true
	site.VibeGuard.AdaptiveThreshold = 2
	const local = "203.0.113.18"
	for range 2 {
		v := f.s.pipeline.Inspect(site, httptest.NewRequest("GET", "/swagger", nil), local)
		if v.Action != "block" {
			t.Fatal(v)
		}
	}
	if v := inspect(local); v.RuleID != "fleet-"+local {
		t.Fatal("hub callback failed", v)
	}
	if got := heartbeat(f, b, known); len(got.GlobalBans) != 1 || got.GlobalBans[0].NodeID != "hub" || got.GlobalBans[0].IPCIDR != local {
		t.Fatal(got)
	}
}

func TestFleetBanLimitsAndConcurrency(t *testing.T) {
	f := setup(t)
	a, b := joinPeer(f, "a"), joinPeer(f, "b")
	until := time.Now().UTC().Add(time.Hour)
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			n := []fleetPeer{a, b}[i%2]
			body, _ := json.Marshal(model.FleetHeartbeatRequest{DynamicBans: []model.FleetBan{{IPCIDR: "203.0.113.8", ExpiresAt: until}}})
			if w := fleetRequest(f.s, n, "POST", "/fleet/heartbeat", body); w.Code != 200 {
				t.Errorf("heartbeat %d", w.Code)
			}
		})
	}
	wg.Wait()
	got := heartbeat(f, a, model.FleetHeartbeatRequest{DynamicBans: []model.FleetBan{{IPCIDR: "203.0.113.8", ExpiresAt: until}}})
	if len(got.GlobalBans) != 1 || got.GlobalBans[0].NodeID != min(a.NodeID, b.NodeID) {
		t.Fatal("unstable tie", got)
	}
	reg := &f.s.fleetBans
	reg.mu.Lock()
	defer reg.mu.Unlock()
	for i := range 5 {
		var bans []model.FleetBan
		for j := range 2050 {
			bans = append(bans, model.FleetBan{IPCIDR: fmt.Sprintf("10.%d.%d.%d", i, j/256, j%256), ExpiresAt: until})
		}
		id := fmt.Sprint(i)
		reg.report(id, bans, time.Now())
		if len(reg.reports[id]) != 2048 {
			t.Fatal("per-node limit")
		}
	}
	merged, hash, err := f.s.refreshFleetBans()
	if err != nil || len(merged) != 10000 {
		t.Fatal("global limit", len(merged), err)
	}
	_, again, err := f.s.refreshFleetBans()
	if err != nil || hash != again {
		t.Fatal("unstable capped hash", err)
	}
}

func TestFleetJoinDefaults(t *testing.T) {
	f := setup(t)
	defaults := func() map[string]any {
		return f.call("GET", "/fleet/tokens", "", 200)["join_defaults"].(map[string]any)
	}
	if defaults()["tls_mode"] != "https" {
		t.Fatal("Hub without a certificate must use HTTPS validation")
	}
	f.call("POST", "/fleet/tokens", `{"hub_url":"https://edge.example","tls_mode":"hub_pin"}`, 400)
	hubPin := strings.Repeat("ab", 32)
	f.s.SetHubCertPin(hubPin)
	if defaults()["tls_mode"] != "hub_pin" {
		t.Fatal("expected direct Hub pin by default")
	}
	for _, raw := range []string{
		"http://hub", "https://", "https://admin:pass@hub", "https://hub:0", "https://hub:65536",
		"https://hub:", "https://hub/api", "https://hub/?", "https://hub#", "https://hub%2F",
		"https://[wrong]", "https://hub..test", "https://hub;echo", "https://hu\nb", "https://hub:1:2",
	} {
		if _, err := joinOrigin(raw); err == nil {
			t.Errorf("accepted invalid URL %q", raw)
		}
	}
	for _, raw := range []string{
		`{"hub_url":"https://hub","tls_mode":"insecure"}`,
		`{"hub_url":"https://hub","tls_mode":"custom_pin","custom_pin":"abcd"}`,
		`{"hub_url":"https://hub","tls_mode":"custom_pin"}`,
		`{"hub_url":"https://hub","tls_mode":"https","custom_pin":"abc"}`,
		`{"hub_url":"https://hub"}`, `{"tls_mode":"https"}`,
		`{"hub_url":"http://hub","tls_mode":"https"}`,
	} {
		f.call("POST", "/fleet/tokens", raw, 400)
	}
	if len(f.call("GET", "/fleet/tokens", "", 200)["items"].([]any)) != 0 {
		t.Fatal("invalid settings created a token")
	}
	custom := strings.Repeat("CD:", 31) + "CD"
	want := strings.Repeat("cd", 32)
	tok := f.call("POST", "/fleet/tokens", fmt.Sprintf(`{"hub_url":"https://Edge.Example:8443/","tls_mode":"custom_pin","custom_pin":%q}`, custom), 200)
	if tok["hub_cert_pin"] != want || !strings.Contains(tok["command"].(string), "--pin '"+want+"'") ||
		!strings.Contains(tok["command"].(string), "--hub 'https://edge.example:8443'") {
		t.Fatal("custom origin or fingerprint not normalized")
	}
	legacy := f.call("POST", "/fleet/tokens", "{}", 200)
	if legacy["hub_cert_pin"] != hubPin || legacy["hub_url"] != "https://example.com" {
		t.Fatal("legacy command changed")
	}
	if got := defaults(); !reflect.DeepEqual(got, map[string]any{"tls_mode": "custom_pin", "hub_url": "https://edge.example:8443", "custom_pin": want}) {
		t.Fatal("legacy call overwrote defaults or saved unexpected fields")
	}
	direct := f.call("POST", "/fleet/tokens", `{"hub_url":"https://[::1]:9443","tls_mode":"hub_pin"}`, 200)
	if direct["hub_cert_pin"] != hubPin || direct["hub_url"] != "https://[::1]:9443" || defaults()["custom_pin"] != nil {
		t.Fatal("direct mode retained stale proxy settings")
	}
	f.s.SetHubCertPin("")
	f.call("POST", "/fleet/tokens", `{"hub_url":"https://[::1]:9443","tls_mode":"hub_pin"}`, 400)
	if defaults()["tls_mode"] != "hub_pin" {
		t.Fatal("missing Hub certificate silently changed verification mode")
	}
}

func TestFleetJoinBehindTLSProxy(t *testing.T) {
	f := setup(t)
	f.s.SetHubCertPin(strings.Repeat("ab", 32))
	hub := httptest.NewServer(f.s)
	defer hub.Close()
	target, err := url.Parse(hub.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(target))
	defer proxy.Close()
	tok := f.call("POST", "/fleet/tokens", fmt.Sprintf(`{"hub_url":%q,"tls_mode":"https"}`, proxy.URL), 200)
	if tok["hub_cert_pin"] != "" || strings.Contains(tok["command"].(string), " --pin ") ||
		!strings.Contains(tok["command"].(string), "--hub '"+proxy.URL+"'") {
		t.Fatal("standard HTTPS command unexpectedly pinned the internal certificate")
	}
	if !strings.Contains(tok["command"].(string), " --no-demo-site ") {
		t.Fatal("proxy enrollment must skip the demo listener on new nodes")
	}
	client, err := fleet.NewHTTPClient(tok["hub_url"].(string), tok["hub_cert_pin"].(string))
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	// Model a node that trusts the proxy CA, without modifying system roots.
	tls := client.Transport.(*http.Transport).TLSClientConfig
	if tls.InsecureSkipVerify {
		t.Fatal("disabled chain/hostname verification")
	}
	tls.RootCAs = proxy.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	body, _ := json.Marshal(model.FleetRegisterRequest{Token: tok["token"].(string), Name: "standard"})
	resp, err := client.Post(proxy.URL+"/api/v1/fleet/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}

	pin := fmt.Sprintf("%x", sha256.Sum256(proxy.Certificate().Raw))
	tok = f.call("POST", "/fleet/tokens", fmt.Sprintf(`{"hub_url":%q,"tls_mode":"custom_pin","custom_pin":%q}`, proxy.URL, pin), 200)
	join := func(fingerprint string) (model.FleetAgentConfig, error) {
		return fleet.Join(t.Context(), t.TempDir(), tok["hub_url"].(string), tok["token"].(string), fingerprint, "pinned", "", "test", "test")
	}
	if _, err = join(f.s.certPin()); err == nil || !strings.Contains(err.Error(), "pin mismatch") {
		t.Fatalf("unexpected mismatch result: %v", err)
	}
	cfg, err := join(tok["hub_cert_pin"].(string))
	if err != nil || cfg.HubCertPin != pin || cfg.HubURL != proxy.URL {
		t.Fatal("join via proxy failed", err)
	}
	if f.call("GET", "/fleet/nodes", "", 200)["summary"].(map[string]any)["total_nodes"] != float64(2) {
		t.Fatal("expected two registered nodes")
	}
}
