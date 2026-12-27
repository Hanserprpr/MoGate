package fleet

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mogate/internal/model"
)

func reply(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"code": 0, "message": "ok", "data": data})
}

func receive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for fleet worker")
		var zero T
		return zero
	}
}

func testAgent(t *testing.T, url string, opts AgentOptions) *Agent {
	t.Helper()
	opts.Config = model.FleetAgentConfig{HubURL: url, NodeID: "agent", NodeName: "edge", NodeToken: "secret"}
	a, err := NewAgent(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	return a
}

func checkAuth(t *testing.T, r *http.Request) {
	t.Helper()
	if r.Header.Get("X-MoGate-Node-ID") != "agent" || r.Header.Get("Authorization") != "Bearer secret" {
		t.Error("missing node authentication")
	}
}

func TestTLSPinning(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer s.Close()
	pin := fmt.Sprintf("%x", sha256.Sum256(s.Certificate().Raw))
	for _, tc := range []struct {
		name, pin string
		ok        bool
	}{
		{"pinned", pin, true}, {"uppercase", strings.ToUpper(pin), true},
		{"wrong", strings.Repeat("0", 64), false}, {"untrusted", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewHTTPClient(s.URL, tc.pin)
			if err != nil {
				t.Fatal(err)
			}
			defer c.CloseIdleConnections()
			cfg := c.Transport.(*http.Transport).TLSClientConfig
			if cfg.MinVersion != tls.VersionTLS12 || cfg.InsecureSkipVerify != (tc.pin != "") {
				t.Fatal("wrong TLS policy")
			}
			if cfg.VerifyPeerCertificate != nil && cfg.VerifyPeerCertificate(nil, nil) == nil {
				t.Fatal("accepted a missing leaf certificate")
			}
			resp, err := c.Get(s.URL)
			if resp != nil {
				resp.Body.Close()
			}
			if (err == nil) != tc.ok {
				t.Fatalf("expected success=%t, got %v", tc.ok, err)
			}
		})
	}
	for _, invalid := range []string{"ab", strings.Repeat("z", 64), pin + "00"} {
		if _, err := NewHTTPClient(s.URL, invalid); err == nil {
			t.Fatal("accepted invalid pin")
		}
	}
}

func TestHubURLAndRedirects(t *testing.T) {
	for _, invalid := range []string{"", "http://hub.test", "http://127.0.0.2", "http://localhost.example", "ftp://localhost", "https://user@hub.test", "https://host?a", "https://host#abc"} {
		if _, err := NewHTTPClient(invalid, ""); err == nil {
			t.Errorf("accepted invalid URL %q", invalid)
		}
	}
	for _, ok := range []string{"http://127.0.0.1:9000", "http://localhost", "http://[::1]", "https://example.com/base"} {
		if _, err := NewHTTPClient(ok, ""); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/other" {
			t.Error("followed redirect carrying credentials")
			return
		}
		checkAuth(t, r)
		http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
	}))
	defer s.Close()
	a := testAgent(t, s.URL, AgentOptions{})
	if err := a.heartbeat(t.Context()); err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatalf("expected redirect rejection, got %v", err)
	}
}

func TestJoinLeaveAndAtomicCredentials(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fleet-agent.json")
	if cfg, err := LoadAgentConfig(dir); err != nil || cfg != nil {
		t.Fatal("expected standalone startup", err)
	}
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req model.FleetRegisterRequest
		want := model.FleetRegisterRequest{Token: "once", Name: "edge", Group: "east", Version: "v1", EngineVersion: "v2", OSArch: runtime.GOOS + "/" + runtime.GOARCH}
		if r.Method != "POST" || r.URL.Path != "/base/api/v1/fleet/register" || r.Header.Get("Authorization") != "" ||
			r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&req) != nil || req != want {
			t.Error("bad registration request")
		}
		reply(w, model.FleetRegisterResponse{NodeID: "agent", NodeName: "server-name", NodeToken: "new-secret", PolicyRevision: 7})
	}))
	defer s.Close()
	pin := fmt.Sprintf("%x", sha256.Sum256(s.Certificate().Raw))
	cfg, err := Join(t.Context(), dir, s.URL+"/base/", "once", pin, "edge", "east", "v1", "v2")
	if err != nil || cfg.HubURL != s.URL+"/base" || cfg.NodeName != "server-name" || cfg.NodeID != "agent" ||
		cfg.NodeToken != "new-secret" || cfg.HubCertPin != pin || cfg.JoinedAt.IsZero() {
		t.Fatal("wrong registration result", err)
	}
	if st, err := os.Lstat(path); err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
		t.Fatal("credential file must be regular and private", err)
	}
	if raw, err := os.ReadFile(target); err != nil || string(raw) != "unchanged" {
		t.Fatal("followed symlink on save", err)
	}
	if got, err := LoadAgentConfig(dir); err != nil || got == nil || *got != cfg {
		t.Fatal("credentials did not round trip", err)
	}
	for range 2 {
		if err := Leave(dir); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("credential file still exists", err)
	}
	for _, bad := range []string{"{", "null", "{}"} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadAgentConfig(dir); err == nil {
			t.Error("accepted invalid credentials")
		}
	}
}

func TestFailedJoinPreservesCredentials(t *testing.T) {
	dir := t.TempDir()
	old := model.FleetAgentConfig{HubURL: "https://old", NodeID: "old", NodeToken: "keep-me"}
	if err := SaveAgentConfig(dir, old); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		`{"code":403,"message":"once","data":{"node_id":"a","node_token":"b"}}`,
		`{"code":0,"data":{"node_id":"a"}}`, `{"code":0,"data":null}`, `invalid`,
	} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, body) }))
		_, err := Join(t.Context(), dir, s.URL, "once", "", "node", "", "", "")
		s.Close()
		if err == nil || strings.Contains(err.Error(), "once") {
			t.Fatal("expected a non-secret registration error")
		}
		if got, err := LoadAgentConfig(dir); err != nil || got == nil || *got != old {
			t.Fatal("lost previous credentials", err)
		}
	}
}

func TestSnapshotIntegrityAndAcknowledgement(t *testing.T) {
	var beats, snapshots atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/fleet/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		checkAuth(t, r)
		var req model.FleetHeartbeatRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		if req.Version != "v1" || req.EngineVersion != "v2" || req.OSArch != osArch || req.CPUPercent != 1 ||
			req.MemoryRSSMB != 2 || req.QPS != 3 || req.BlockedPS != 4 || req.ActiveSites != 5 || req.DLPStats.Masked != 6 {
			t.Error("missing telemetry")
		}
		i := int(beats.Add(1)) - 1
		revs := []int64{0, 7, 7, 7, 8, 8, 8}
		errs := []string{"", "", "SHA-256", "validation", "", "node ID", ""}
		if req.AppliedRevision != revs[i] || len(req.LastError) > 512 || !strings.Contains(req.LastError, errs[i]) || (errs[i] == "" && req.LastError != "") {
			t.Errorf("heartbeat %d: revision %d, error %.50q", i, req.AppliedRevision, req.LastError)
		}
		reply(w, model.FleetHeartbeatResponse{DesiredRevision: min(8, 7+int64(i)), SyncRequired: i == 4})
	})
	mux.HandleFunc("GET /api/v1/fleet/snapshot", func(w http.ResponseWriter, r *http.Request) {
		checkAuth(t, r)
		i := snapshots.Add(1)
		snap := model.FleetSnapshot{NodeID: "agent", Revision: min(8, 6+int64(i)), GeneratedAt: time.Now().UTC()}
		if i == 5 {
			snap.NodeID = "other"
		}
		raw, _ := json.Marshal(snap)
		snap.SHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
		if i == 2 {
			snap.Settings.BlockPageTitle = "tampered"
		}
		reply(w, snap)
	})
	s := httptest.NewServer(mux)
	defer s.Close()
	var applied []int64
	a := testAgent(t, s.URL, AgentOptions{
		Version: "v1", EngineVersion: "v2",
		Metrics: func() (float64, float64, float64, float64, int, model.DLPStats) {
			return 1, 2, 3, 4, 5, model.DLPStats{Masked: 6}
		},
		ApplySnapshot: func(snap model.FleetSnapshot) error {
			if snap.NodeID != "agent" || snap.Settings.BlockPageTitle != "" {
				t.Fatal("invalid snapshot reached apply")
			}
			applied = append(applied, snap.Revision)
			if len(applied) == 2 {
				return errors.New("validation " + strings.Repeat("错", 600))
			}
			return nil
		},
	})
	for i, wantErr := range []bool{false, true, true, false, true, false, false} {
		if err := a.heartbeat(t.Context()); (err != nil) != wantErr {
			t.Fatalf("heartbeat %d: %v", i, err)
		}
	}
	if snapshots.Load() != 6 || fmt.Sprint(applied) != "[7 8 8 8]" {
		t.Fatalf("snapshots=%d, apply calls=%v", snapshots.Load(), applied)
	}
}

func TestNotifyBanAndGlobalReplacement(t *testing.T) {
	local := model.FleetBan{IPCIDR: "192.0.2.8", Source: "vibe", ExpiresAt: time.Now().UTC().Add(time.Hour)}
	remote := model.FleetBan{IPCIDR: "192.0.2.9", NodeID: "other", ExpiresAt: local.ExpiresAt}
	var enabled atomic.Bool
	var count atomic.Int32
	applied := make(chan []model.FleetBan, 4)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkAuth(t, r)
		var req model.FleetHeartbeatRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		i := count.Add(1)
		resp := model.FleetHeartbeatResponse{GlobalBansChanged: true, BansHash: "remote", GlobalBans: []model.FleetBan{remote}}
		switch i {
		case 1:
			if req.KnownBansHash != "" || len(req.DynamicBans) != 0 {
				t.Error("unexpected startup bans")
			}
		case 2:
			if req.KnownBansHash != "remote" || len(req.DynamicBans) != 1 || req.DynamicBans[0] != local {
				t.Error("missing local ban or hash")
			}
			resp.BansHash, resp.GlobalBans = "both", []model.FleetBan{local, remote}
		case 3:
			if req.KnownBansHash != "both" || len(req.DynamicBans) != 0 {
				t.Error("unexpected shared feedback")
			}
			resp.BansHash, resp.GlobalBans = "empty", nil
		default:
			t.Error("unexpected extra push")
		}
		reply(w, resp)
	}))
	t.Cleanup(s.Close)
	a := testAgent(t, s.URL, AgentOptions{
		DynamicBans: func() []model.FleetBan {
			if enabled.Load() {
				return []model.FleetBan{local}
			}
			return nil
		},
		ApplyGlobalBans: func(b []model.FleetBan) error { applied <- b; return nil },
	})
	if a.opts.HeartbeatInterval != 10*time.Second || a.opts.EventFlushInterval != 3*time.Second || cap(a.bans) != 1 {
		t.Fatal("wrong defaults")
	}
	a.Start(t.Context())
	if b := receive(t, applied); len(b) != 1 || b[0] != remote {
		t.Fatal("missing incoming ban")
	}
	enabled.Store(true)
	for range 1000 {
		a.NotifyBan()
	}
	if b := receive(t, applied); len(b) != 2 || b[0] != local || b[1] != remote {
		t.Fatal("missing merged bans")
	}
	start := time.Now()
	enabled.Store(false)
	a.NotifyBan()
	if b := receive(t, applied); len(b) != 0 || time.Since(start) < 800*time.Millisecond {
		t.Fatal("ban clear or push throttling failed")
	}
}

func TestBanHashOnlyAfterSuccess(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req model.FleetHeartbeatRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		i := calls.Add(1)
		if (i < 3 && req.KnownBansHash != "") || (i == 3 && req.KnownBansHash != "accepted") || (req.LastError != "") != (i == 2) {
			t.Error("incorrect ban acknowledgement")
		}
		reply(w, model.FleetHeartbeatResponse{GlobalBansChanged: i < 3, BansHash: "accepted"})
	}))
	defer s.Close()
	tries := 0
	a := testAgent(t, s.URL, AgentOptions{ApplyGlobalBans: func([]model.FleetBan) error {
		tries++
		if tries == 1 {
			return errors.New("invalid shared list")
		}
		return nil
	}})
	for i := range 3 {
		if err := a.heartbeat(t.Context()); (err != nil) != (i == 0) {
			t.Fatal(i, err)
		}
	}
	if tries != 2 {
		t.Fatal("unchanged set applied again")
	}
}

func TestBoundedQueueDropsNewest(t *testing.T) {
	a := testAgent(t, "http://127.0.0.1", AgentOptions{})
	a.EnqueueEvent(model.AttackEvent{SelfTest: true})
	headers := map[string]string{"test": "original"}
	for i := range 1024 {
		a.EnqueueEvent(model.AttackEvent{ID: fmt.Sprint(i), NodeID: "wrong", NodeName: "wrong", Headers: headers})
	}
	headers["test"] = "changed"
	if len(a.events) != 512 || cap(a.events) != 512 {
		t.Fatal("incorrect queue bound")
	}
	for i := range 512 {
		e := <-a.events
		if e.ID != fmt.Sprint(i) || e.NodeID != "agent" || e.NodeName != "edge" || e.Headers["test"] != "original" {
			t.Fatal("wrong queue order or event identity")
		}
	}
}

func TestEventBatchingAndPeriodicFlush(t *testing.T) {
	batches := make(chan []model.AttackEvent, 4)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/fleet/heartbeat", func(w http.ResponseWriter, r *http.Request) { reply(w, model.FleetHeartbeatResponse{}) })
	mux.HandleFunc("POST /api/v1/fleet/events", func(w http.ResponseWriter, r *http.Request) {
		checkAuth(t, r)
		var body model.FleetEventsRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		batches <- body.Events
		w.WriteHeader(http.StatusOK)
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	a := testAgent(t, s.URL, AgentOptions{EventFlushInterval: 500 * time.Millisecond})
	for i := range 103 {
		a.EnqueueEvent(model.AttackEvent{ID: fmt.Sprint(i)})
	}
	a.Start(t.Context())
	n := 0
	for _, want := range []int{50, 50, 3} {
		batch := receive(t, batches)
		if len(batch) != want {
			t.Fatalf("batch size %d, want %d", len(batch), want)
		}
		for _, e := range batch {
			if e.NodeID != "agent" || e.NodeName != "edge" || e.ID != fmt.Sprint(n) {
				t.Fatal("wrong event attribution or order")
			}
			n++
		}
	}
}

func TestHubDownRecoveryAndShutdown(t *testing.T) {
	var beats atomic.Int32
	stalled := make(chan struct{})
	canceled := make(chan struct{})
	recovered := make(chan struct{}, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/fleet/events", func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		close(stalled)
		<-r.Context().Done()
		close(canceled)
	})
	mux.HandleFunc("POST /api/v1/fleet/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		checkAuth(t, r)
		switch beats.Add(1) {
		case 1:
			w.WriteHeader(401)
		case 2:
			w.WriteHeader(503)
		case 3:
			io.WriteString(w, "invalid JSON")
		default:
			reply(w, model.FleetHeartbeatResponse{DesiredRevision: 9})
		}
	})
	mux.HandleFunc("GET /api/v1/fleet/snapshot", func(w http.ResponseWriter, r *http.Request) {
		snap := model.FleetSnapshot{NodeID: "agent", Revision: 9}
		snap.SHA256, _ = SnapshotDigest(snap)
		reply(w, snap)
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	a := testAgent(t, s.URL, AgentOptions{HeartbeatInterval: 30 * time.Millisecond, EventFlushInterval: time.Hour,
		ApplySnapshot: func(s model.FleetSnapshot) error { recovered <- struct{}{}; return nil },
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a.Start(ctx)
	a.Start(ctx)
	for range 50 {
		a.EnqueueEvent(model.AttackEvent{})
	}
	receive(t, stalled)
	for range 1024 {
		a.EnqueueEvent(model.AttackEvent{})
	}
	receive(t, recovered)
	cancel()
	receive(t, canceled)
	a.Close()
	if a.appliedRevision != 9 || beats.Load() < 4 {
		t.Fatal("failed to recover from Hub outage")
	}
}

func TestCloseInterruptsHeartbeat(t *testing.T) {
	entered := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		close(entered)
		<-r.Context().Done()
	}))
	t.Cleanup(s.Close)
	a := testAgent(t, s.URL, AgentOptions{})
	a.Start(t.Context())
	receive(t, entered)
	done := make(chan struct{})
	go func() { a.Close(); close(done) }()
	receive(t, done)
	a.EnqueueEvent(model.AttackEvent{})
	a.NotifyBan()
}

func TestLargeEventBatchRespectsHubLimit(t *testing.T) {
	var count atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkAuth(t, r)
		var body model.FleetEventsRequest
		if r.ContentLength > 1<<20 || json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body) != nil {
			t.Error("batch exceeded Hub request limit")
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		for _, e := range body.Events {
			if i := count.Add(1); e.ID != fmt.Sprint(i) {
				t.Error("events arrived out of order")
			}
		}
		reply(w, map[string]int{"accepted": len(body.Events)})
	}))
	defer s.Close()
	a := testAgent(t, s.URL, AgentOptions{})
	batch := make([]model.AttackEvent, 50)
	for i := range batch {
		batch[i] = model.AttackEvent{ID: fmt.Sprint(i + 1), RequestBody: strings.Repeat("a", 16<<10), RawRequest: strings.Repeat("b", 20<<10)}
	}
	if err := a.uploadEvents(t.Context(), batch); err != nil || count.Load() != 50 {
		t.Fatal("large batch not fully delivered", err)
	}
}

func TestUnreachableHubKeepsLastRevision(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("unexpected request") }))
	s.Close()
	a := testAgent(t, s.URL, AgentOptions{})
	a.appliedRevision = 12
	a.knownBansHash = "last-good"
	a.lastError = "previous sync error"
	if err := a.heartbeat(t.Context()); err == nil || a.appliedRevision != 12 || a.knownBansHash != "last-good" || a.lastError != "previous sync error" {
		t.Fatal("Hub failure lost pending acknowledgement")
	}
}
