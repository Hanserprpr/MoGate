package api

import (
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mogate/internal/storage"
)

const ticketPath = "/events/stream/ticket"

func (f *fixture) ticket() string {
	f.t.Helper()
	start := time.Now()
	data := f.call("POST", ticketPath, "", 200)
	key := data["ticket"].(string)
	raw, err := hex.DecodeString(key)
	if err != nil || len(raw) != 32 {
		f.t.Fatal("invalid ticket encoding")
	}
	exp, err := time.Parse(time.RFC3339, data["expires_at"].(string))
	if err != nil || exp.Before(start.Add(30*time.Second)) || exp.After(time.Now().Add(30*time.Second)) {
		f.t.Fatal("invalid ticket expiry", exp, err)
	}
	return key
}

func (f *fixture) rejectTicket(key string) {
	f.t.Helper()
	unauthenticated := *f
	unauthenticated.token = ""
	unauthenticated.call("GET", "/events/stream?ticket="+key, "", 401)
}

// Require a server-side EOF, not a timeout or a client-initiated close.
func requireStreamClosed(t *testing.T, resp *http.Response) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, resp.Body)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal("stream read failed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not close the stream promptly")
	}
}

func TestStreamTicketScopeReplayAndExpiry(t *testing.T) {
	f := setup(t)
	key := f.ticket()
	unauthenticated := *f
	unauthenticated.token = ""
	unauthenticated.call("GET", "/auth/me?ticket="+key, "", 401)
	unauthenticated.call("POST", ticketPath+"?ticket="+key, "", 401)
	unauthenticated.call("GET", "/events/stream?token="+f.token, "", 401)
	f.call("GET", "/events/stream?token="+f.token, "", 401)
	f.openStream(key)
	f.rejectTicket(key)

	expired := f.ticket()
	f.s.sessionMu.Lock()
	grant := f.s.streamTickets[expired]
	grant.expiresAt = time.Now().Add(-time.Second)
	f.s.streamTickets[expired] = grant
	f.s.sessionMu.Unlock()
	f.rejectTicket(expired)

	key = f.ticket()
	const attempts = 16
	results := make(chan error, attempts)
	for range attempts {
		go func() {
			r := httptest.NewRequest("GET", "/api/v1/events/stream?ticket="+key, nil)
			_, err := f.s.authenticate(r)
			results <- err
		}()
	}
	success := 0
	for range attempts {
		if err := <-results; err == nil {
			success++
		} else if err != unauthorized {
			t.Fatal(err)
		}
	}
	if success != 1 {
		t.Fatalf("ticket granted %d concurrent connections", success)
	}
}

func TestLogoutRevokesOnlyCurrentSession(t *testing.T) {
	f := setup(t)
	other := *f
	other.token = f.call("POST", "/auth/login", testLogin, 200)["token"].(string)
	if other.token == f.token {
		t.Fatal("two logins shared a token")
	}
	bearer, ticket := f.openStream(""), f.openStream(f.ticket())
	pending, survivor := f.ticket(), other.ticket()
	r := httptest.NewRequest("GET", "/api/v1/events/stream", nil)
	r.Header.Set("Authorization", "Bearer "+f.token)
	auth, err := f.s.authenticate(r)
	if err != nil {
		t.Fatal(err)
	}
	if f.call("POST", "/auth/logout", "", 200)["logged_out"] != true {
		t.Fatal("missing logout confirmation")
	}
	requireStreamClosed(t, bearer)
	requireStreamClosed(t, ticket)
	f.call("GET", "/auth/me", "", 401)
	f.call("GET", "/events/stream", "", 401)
	f.call("POST", ticketPath, "", 401)
	f.s.sessionMu.Lock()
	_, stillPending := f.s.streamTickets[pending]
	until := f.s.revokedSessions[auth.id]
	f.s.sessionMu.Unlock()
	if stillPending || !until.Equal(auth.expiresAt) {
		t.Fatal("incorrect revocation lifetime or pending ticket retained")
	}
	f.rejectTicket(pending)

	// Simulate logout occurring between authentication and route dispatch.
	w := httptest.NewRecorder()
	f.s.mux.ServeHTTP(w, withAuth(r, auth))
	if w.Code != 401 {
		t.Fatal("stream registered after logout")
	}
	if _, err := f.s.streamTicket(withAuth(r, auth)); err != unauthorized {
		t.Fatal("ticket minted after logout")
	}
	other.call("GET", "/auth/me", "", 200)
	other.openStream(survivor)
}

func TestLogoutSurvivesRestart(t *testing.T) {
	f := setup(t)
	dir := f.s.Store.DataDir()
	survivor := f.call("POST", "/auth/login", testLogin, 200)["token"].(string)
	f.call("POST", "/auth/logout", "", 200)
	f.call("GET", "/auth/me", "", 401)
	if err := f.s.proxy.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Store.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	restarted := startFixture(t, db, f.port)
	restarted.token = f.token
	restarted.call("GET", "/auth/me", "", 401)
	restarted.call("POST", ticketPath, "", 401)
	// A rotated signing key would also reject the logged-out JWT.
	restarted.token = survivor
	restarted.call("GET", "/auth/me", "", 200)
}

func TestRestartWithRevocationOverflow(t *testing.T) {
	f := setup(t)
	dir := f.s.Store.DataDir()
	if err := f.s.proxy.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Store.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", filepath.Join(dir, "mogate.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = raw.Exec(`WITH RECURSIVE ids(id) AS (
		VALUES(0) UNION ALL SELECT id+1 FROM ids WHERE id < ?
	) INSERT INTO revoked_sessions SELECT CAST(id AS TEXT), ? FROM ids`,
		maxRevokedSessions, time.Now().Add(time.Hour).Unix())
	if err := errors.Join(err, raw.Close()); err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	restarted := startFixture(t, db, f.port)
	restarted.token = f.token
	restarted.call("GET", "/auth/me", "", 200)
	s := restarted.s
	if len(s.revokedSessions) != maxRevokedSessions {
		t.Fatal("revocation cache exceeded its limit after restart")
	}
	u, err := db.User("admin")
	if err != nil {
		t.Fatal(err)
	}
	for i := range maxRevokedSessions + 1 {
		id := fmt.Sprint(i)
		if _, cached := s.revokedSessions[id]; !cached {
			_, err := s.resolveSession(session{username: u.Username, id: id, revision: revision(u), expiresAt: time.Now().Add(time.Hour)})
			if err != unauthorized {
				t.Fatal("accepted a revocation held only on disk")
			}
			return
		}
	}
	t.Fatal("expected one revocation held only on disk")
}

func TestStreamTicketQuotaPerUser(t *testing.T) {
	admin := setup(t)
	admin.call("POST", "/system/users", `{"username":"reader","role":"auditor","password":"reader-password"}`, 200)
	first, second := *admin, *admin
	for _, reader := range []*fixture{&first, &second} {
		reader.token = admin.call("POST", "/auth/login", `{"username":"reader","password":"reader-password"}`, 200)["token"].(string)
	}
	original := admin.ticket()
	var keys [100]string
	for i := range keys {
		if i%2 == 0 {
			keys[i] = first.ticket()
		} else {
			keys[i] = second.ticket()
		}
	}
	fresh := admin.ticket()
	s := admin.s
	s.sessionMu.Lock()
	defer s.sessionMu.Unlock()
	if len(s.streamTickets) != 16+2 || s.streamTickets[original].username != "admin" || s.streamTickets[fresh].username != "admin" {
		t.Fatal("auditor displaced an admin ticket or exceeded the per-user quota")
	}
	for i, key := range keys {
		if _, ok := s.streamTickets[key]; ok != (i >= len(keys)-16) {
			t.Fatalf("unexpected retention for ticket %d", i)
		}
	}
}

func TestPasswordChangeRevokesStreamsAndRemovesBootstrapPassword(t *testing.T) {
	f := setup(t)
	file := filepath.Join(f.s.Store.DataDir(), "initial-admin-password")
	if err := os.WriteFile(file, []byte("bootstrap"), 0600); err != nil {
		t.Fatal(err)
	}
	stream, unused := f.openStream(""), f.ticket()
	f.call("PUT", "/auth/password", `{"old_password":"wrong","new_password":"changed-password"}`, 401)
	if _, err := os.Stat(file); err != nil {
		t.Fatal("failed password change removed bootstrap password", err)
	}
	res := f.call("PUT", "/auth/password", `{"old_password":"`+testAdminPassword+`","new_password":"changed-password"}`, 200)
	requireStreamClosed(t, stream)
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("bootstrap password still present", err)
	}
	f.rejectTicket(unused)
	f.call("GET", "/auth/me", "", 401)
	f.token = res["token"].(string)
	f.call("GET", "/auth/me", "", 200)
}

func TestTOTPChangesRotateSessionsAndDisconnectStreams(t *testing.T) {
	f := setup(t)
	initial := f.token
	secret := f.call("POST", "/auth/2fa/setup", "", 200)["secret"].(string)
	key, err := totpEncoding.DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	for _, enable := range []bool{true, false} {
		old := *f
		code := totp(key, time.Now().Unix()/30)
		login := testLogin
		if !enable {
			login = fmt.Sprintf(`{"username":"admin","password":%q,"totp_code":%q}`, testAdminPassword, code)
		}
		other := *f
		other.token = f.call("POST", "/auth/login", login, 200)["token"].(string)
		stream, otherStream, unused := f.openStream(""), other.openStream(other.ticket()), other.ticket()
		path, body := "/auth/2fa/enable", fmt.Sprintf(`{"secret":%q,"code":%q}`, secret, code)
		if !enable {
			path, body = "/auth/2fa/disable", fmt.Sprintf(`{"password":%q,"code":%q}`, testAdminPassword, code)
		}
		res := f.call("POST", path, body, 200)
		if res["enabled"] != enable || res["token"] == old.token || res["user"].(map[string]any)["username"] != "admin" {
			t.Fatal("missing refreshed login result")
		}
		if _, err := time.Parse(time.RFC3339, res["expires_at"].(string)); err != nil {
			t.Fatal(err)
		}
		requireStreamClosed(t, stream)
		requireStreamClosed(t, otherStream)
		old.call("GET", "/auth/me", "", 401)
		other.call("GET", "/auth/me", "", 401)
		f.rejectTicket(unused)
		if f.call("GET", "/auth/2fa/status", "", 200)["enabled"] != enable {
			t.Fatal("refreshed token returned wrong 2FA status")
		}
	}
	f.token = initial
	f.call("GET", "/auth/me", "", 401) // disabling 2FA restored the original revision
}

func TestUserEditAndDeleteDisconnectStreams(t *testing.T) {
	admin := setup(t)
	admin.call("POST", "/system/users", `{"username":"viewer","password":"viewer-password","role":"operator"}`, 200)
	for _, method := range []string{"PUT", "DELETE"} {
		viewer := *admin
		viewer.token = admin.call("POST", "/auth/login", `{"username":"viewer","password":"viewer-password"}`, 200)["token"].(string)
		stream, unused := viewer.openStream(viewer.ticket()), viewer.ticket()
		admin.call(method, "/system/users/viewer", `{"role":"auditor"}`, 200)
		requireStreamClosed(t, stream)
		viewer.rejectTicket(unused)
		viewer.call("GET", "/auth/me", "", 401)
		admin.call("GET", "/auth/me", "", 200)
	}
}

func TestSessionAndExportAudit(t *testing.T) {
	f := setup(t)
	key := f.ticket()
	f.call("GET", backupExportPath, "", 200)
	// Exercise the POST audit path without depending on the secret export body.
	f.call("POST", "/system/users", `{"username":"reader","password":"reader-password","role":"auditor"}`, 200)
	reader := *f
	reader.token = f.call("POST", "/auth/login", `{"username":"reader","password":"reader-password"}`, 200)["token"].(string)
	reader.call("POST", backupExportPath, "{}", 403)
	reader.call("POST", "/auth/logout", "", 200)
	for action, status := range map[string]string{
		"auth.stream_ticket": "success", "auth.logout": "success",
		"backup.export": "success", "backup.export_secrets": "failed",
	} {
		data := f.call("GET", "/system/audit?action="+action, "", 200)
		rows := data["items"].([]any)
		if len(rows) != 1 || rows[0].(map[string]any)["status"] != status {
			t.Fatalf("unexpected audit for %s: %v", action, rows)
		}
		raw, _ := json.Marshal(rows)
		for _, credential := range []string{key, f.token, reader.token} {
			if strings.Contains(string(raw), credential) {
				t.Fatal("credential exposed by audit")
			}
		}
	}
}

func TestTicketRechecksCredentialsAndRevocation(t *testing.T) {
	f := setup(t)
	key := f.ticket()
	u, err := f.s.Store.User("admin")
	if err != nil {
		t.Fatal(err)
	}
	// Change the stored revision independently of the API's proactive purge.
	if err := f.s.Store.SetTOTP(u, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"); err != nil {
		t.Fatal(err)
	}
	f.rejectTicket(key)
	f.call("GET", "/auth/me", "", 401)
	u, err = f.s.Store.User("admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.Store.SetTOTP(u, ""); err != nil {
		t.Fatal(err)
	}
	f.rejectTicket(key) // even an invalid grant was consumed
	f.token = f.call("POST", "/auth/login", testLogin, 200)["token"].(string)
	key = f.ticket()
	f.s.sessionMu.Lock()
	g := f.s.streamTickets[key]
	f.s.revokedSessions[g.id] = g.session.expiresAt
	f.s.sessionMu.Unlock()
	f.rejectTicket(key)
	f.call("GET", "/auth/me", "", 401)
}

func TestSessionTableLimitsAndExpiry(t *testing.T) {
	f := setup(t)
	s := f.s
	future := time.Now().Add(time.Hour)
	past := time.Now().Add(-time.Minute)
	s.sessionMu.Lock()
	for i := range maxStreamTickets {
		s.streamTickets[fmt.Sprint(i)] = streamGrant{expiresAt: future}
	}
	s.sessionMu.Unlock()
	f.call("POST", ticketPath, "", 429)
	s.sessionMu.Lock()
	s.streamTickets["0"] = streamGrant{expiresAt: past}
	s.revokedSessions["expired"] = past
	s.nextSessionGC = time.Time{}
	s.sessionMu.Unlock()
	key := f.ticket()
	s.sessionMu.Lock()
	_, stale := s.revokedSessions["expired"]
	full := len(s.streamTickets) == maxStreamTickets
	for i := range maxRevokedSessions {
		s.revokedSessions[fmt.Sprint(i)] = future
	}
	s.sessionMu.Unlock()
	if stale || !full {
		t.Fatal("expired entries were not swept")
	}
	stream := f.openStream("")
	f.call("POST", "/auth/logout", "", 200)
	requireStreamClosed(t, stream)
	f.call("GET", "/auth/me", "", 401)
	f.rejectTicket(key)
	s.sessionMu.Lock()
	defer s.sessionMu.Unlock()
	if len(s.revokedSessions) != maxRevokedSessions || s.revokedSessions["0"] != future {
		t.Fatal("overflow displaced an unexpired revocation or exceeded capacity")
	}
}
