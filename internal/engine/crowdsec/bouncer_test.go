package crowdsec

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mogate/internal/engine/challenge"
	"mogate/internal/model"
)

var protected = model.Site{ID: "local", Engines: model.Engines{CrowdSec: true}}

func await(t *testing.T, f func() bool) {
	t.Helper()
	for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatal("timed out waiting for CrowdSec state")
}

func TestStreamDeleteAndReload(t *testing.T) {
	t.Setenv("MOGATE_CROWDSEC_MACHINE_ID", "")
	var streams, deletes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "test-key" {
			t.Error("missing API key")
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/decisions/stream":
			n := streams.Add(1)
			if r.URL.Query().Get("startup") != fmt.Sprint(n == 1) {
				t.Errorf("wrong stream cursor: %s", r.RequestURI)
			}
			switch n {
			case 1:
				fmt.Fprint(w, `{"new":[{"id":42,"scope":"Range","value":"192.0.2.0/24","type":"ban","scenario":"local/test","duration":"1h"},{"id":"43","scope":"Ip","value":"192.0.2.2","type":"captcha","duration":"3m"},{"id":99,"scope":"username","value":"someone","type":"ban"}],"deleted":null}`)
			case 2:
				fmt.Fprint(w, `{"new":[{"id":44,"scope":"Ip","value":"2001:db8::1","type":"ban","duration":"1m"}],"deleted":[{"id":42}]}`)
			default:
				fmt.Fprint(w, `{"new":null,"deleted":null}`)
			}
		case "DELETE /v1/decisions/44":
			if deletes.Add(1) == 1 {
				http.Error(w, "denied", 403)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected path: %s", r.RequestURI)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	var b Bouncer
	cfg := model.CrowdSecConfig{Enabled: true, LAPIURL: server.URL + "/", APIKey: "test-key", PollIntervalSec: 1}
	b.Reload(cfg)
	b.Start(t.Context())
	defer b.Close()
	await(t, func() bool { return b.Status().Status == "running" })
	if b.Status().LastSync.IsZero() || len(b.Cache.Decisions()) != 2 {
		t.Fatal(b.Status(), b.Cache.Decisions())
	}
	req := httptest.NewRequest("GET", "/cart", nil)
	const ip = "192.0.2.2"
	if v := b.Detect(protected, req, ip, nil); v.Action != "block" || v.RuleID != "42" || v.RuleMsg != "local/test" {
		t.Fatal(v)
	}
	if v := b.Detect(protected, req, ip, func(id string) bool { return id == "42" }); v.Action != "challenge" || v.RuleID != "43" {
		t.Fatal(v)
	}
	cfg.LogFeedbackEnabled = true
	b.Reload(cfg)
	b.Reload(cfg)
	await(t, func() bool { return b.Detect(protected, req, "2001:db8::1", nil).RuleID == "44" })
	if v := b.Detect(protected, req, ip, nil); v.Action != "challenge" {
		t.Fatal(v)
	}
	w := httptest.NewRecorder()
	site := protected
	site.BotChallenge.Difficulty = 12
	challenge.RenderPoW(w, req, site, ip, "evt", model.PageThemeSafeLine)
	_, tail, _ := strings.Cut(w.Body.String(), `const token = "`)
	token, _, _ := strings.Cut(tail, `"`)
	var nonce int
	for ; nonce < 1<<20; nonce++ {
		h := sha256.Sum256([]byte(token + ":" + strconv.Itoa(nonce)))
		if h[0] == 0 && h[1] < 16 {
			break
		}
	}
	w = httptest.NewRecorder()
	challenge.Verify(w, httptest.NewRequest("POST", challenge.VerifyPath, strings.NewReader(fmt.Sprintf(`{"token":%q,"nonce":%d}`, token, nonce))), site, ip)
	if w.Code != 200 || len(w.Result().Cookies()) != 1 {
		t.Fatal(w.Body.String())
	}
	req.AddCookie(w.Result().Cookies()[0])
	if v := b.Detect(site, req, ip, nil); v.Action != "" {
		t.Fatal("solved challenge", v)
	}
	if ok, err := b.Delete(t.Context(), "nothing"); ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, err := b.Delete(t.Context(), "44"); ok || err == nil || !b.Cache.has("44") || b.Status().Status != "degraded" {
		t.Fatal(ok, err, b.Status())
	}
	if ok, err := b.Delete(t.Context(), "44"); !ok || err != nil || b.Cache.has("44") || deletes.Load() != 2 {
		t.Fatal(ok, err)
	}
	b.Reload(model.CrowdSecConfig{})
	if b.Status().Status != "disabled" || len(b.Cache.Decisions()) != 0 {
		t.Fatal(b.Status())
	}
}

func TestFailedSyncKeepsLastGoodCacheAndRetriesFull(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if r.URL.Query().Get("startup") != fmt.Sprint(n != 2) {
			t.Errorf("wrong cursor on call %d", n)
		}
		switch n {
		case 1:
			fmt.Fprint(w, `{"new":[{"id":1,"value":"192.0.2.1","type":"ban","duration":"2m"}]}`)
		case 2:
			fmt.Fprint(w, `{"deleted":[{"id":1}],"new":[{"id":2,"value":"bad","type":"ban"}]}`)
		default:
			fmt.Fprint(w, `{"new":[],"deleted":[]}`)
		}
	}))
	defer server.Close()
	var b Bouncer
	b.Start(t.Context())
	defer b.Close()
	b.Reload(model.CrowdSecConfig{Enabled: true, LAPIURL: server.URL, PollIntervalSec: 1})
	await(t, func() bool { return b.Status().LastError != "" })
	if !b.Cache.has("1") || b.Status().LastSync.IsZero() || b.Status().Status != "degraded" {
		t.Fatal(b.Status())
	}
	await(t, func() bool { return b.Status().Status == "running" && !b.Cache.has("1") })
}

func TestCancellationAndRedirect(t *testing.T) {
	var redirected atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/other" {
			redirected.Store(true)
		}
		http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	var b Bouncer
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	b.Start(ctx)
	defer b.Close()
	b.Reload(model.CrowdSecConfig{Enabled: true, LAPIURL: server.URL, APIKey: "secret", PollIntervalSec: 3600})
	await(t, func() bool { return b.Status().LastError != "" })
	if redirected.Load() || strings.Contains(b.Status().LastError, "secret") {
		t.Fatal(b.Status())
	}
	cancel()
	await(t, func() bool { return b.Status().Status == "disabled" })
}

func TestFeedback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", "crowdsec-mogate.jsonl")
	var b Bouncer
	e := model.AttackEvent{Engine: "coraza", ClientIP: "192.0.2.1", Action: "blocked", RuleID: "942100", AttackType: "SQLi", RequestBody: "secret", URI: "/private", Headers: map[string]string{"Authorization": "secret"}}
	if err := b.Feedback(e); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("feedback should be off")
	}
	b.Reload(model.CrowdSecConfig{LogFeedbackEnabled: true, LogFilePath: path})
	var wg sync.WaitGroup
	for _, name := range []string{"cc", "coraza", "openappsec", "crowdsec", "ipfilter"} {
		wg.Go(func() {
			event := e
			event.Engine = name
			for range 24 {
				if err := b.Feedback(event); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(data), []byte("\n"))
	if len(lines) != 72 || bytes.Contains(data, []byte("secret")) || bytes.Contains(data, []byte("/private")) {
		t.Fatal(len(lines))
	}
	for _, line := range lines {
		var record map[string]string
		if err := json.Unmarshal(line, &record); err != nil || record["severity"] != "high" || record["client_ip"] != e.ClientIP || record["rule_id"] != e.RuleID || record["timestamp"] == "" {
			t.Fatal(record, err)
		}
	}
	if err := os.Truncate(path, feedbackLimit); err != nil {
		t.Fatal(err)
	}
	if err := b.Feedback(e); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(path)
	if err != nil || len(data) > 1024 || !json.Valid(data) {
		t.Fatal("rotation", len(data), err)
	}
	other := filepath.Join(filepath.Dir(path), "other.log")
	if err := os.WriteFile(other, []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	if b.WriteFeedback(other, e) == nil {
		t.Fatal("accepted unrelated log")
	}
	link := other + ".jsonl"
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if b.WriteFeedback(link, e) == nil {
		t.Fatal("followed symlink")
	}
	if err := os.Link(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if b.WriteFeedback(path, e) == nil {
		t.Fatal("followed hard link")
	}
}

func TestMachineDeleteAndCredentialPinning(t *testing.T) {
	var logins atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/decisions/stream":
			fmt.Fprint(w, `{"new":[{"id":12,"value":"192.0.2.12","type":"ban","duration":"10m"}],"deleted":[]}`)
		case "POST /v1/watchers/login":
			var credentials map[string]string
			if json.NewDecoder(r.Body).Decode(&credentials) != nil || credentials["machine_id"] != "mogate" || credentials["password"] != "secret" {
				t.Error("bad login payload")
			}
			if logins.Add(1) == 1 {
				http.Error(w, "secret", 401)
				return
			}
			fmt.Fprint(w, `{"token":"test-token"}`)
		case "DELETE /v1/decisions/12":
			if r.Header.Get("Authorization") != "Bearer test-token" || r.Header.Get("X-Api-Key") != "" {
				t.Error("expected machine JWT only")
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Error("unexpected endpoint")
		}
	}))
	defer server.Close()
	var b Bouncer
	t.Setenv("MOGATE_CROWDSEC_MACHINE_ID", "mogate")
	t.Setenv("MOGATE_CROWDSEC_MACHINE_PASSWORD", "secret")
	t.Setenv("MOGATE_CROWDSEC_LAPI_URL", "https://unrelated.invalid")
	b.Reload(model.CrowdSecConfig{Enabled: true, LAPIURL: server.URL, APIKey: "key", PollIntervalSec: 3600})
	b.Start(t.Context())
	defer b.Close()
	await(t, func() bool { return b.Status().Status == "running" })
	if ok, err := b.Delete(t.Context(), "12"); ok || err == nil || logins.Load() != 0 {
		t.Fatal("login destination not pinned")
	}
	t.Setenv("MOGATE_CROWDSEC_LAPI_URL", server.URL)
	if ok, err := b.Delete(t.Context(), "12"); ok || err == nil || !b.Cache.has("12") || strings.Contains(b.Status().LastError, "secret") {
		t.Fatal("login failure lost decision or disclosed secret")
	}
	if ok, err := b.Delete(t.Context(), "12"); !ok || err != nil || b.Cache.has("12") || logins.Load() != 2 {
		t.Fatal(ok, err)
	}
}

func TestExpirationAndFailedReplacement(t *testing.T) {
	var c Cache
	if err := c.Replace([]model.Decision{
		{ID: "valid", Value: "192.0.2.1", Type: "ban", Duration: "1h"},
		{ID: "expired", Value: "192.0.2.2", Type: "ban", Duration: "0s"},
		{ID: "negative", Value: "192.0.2.3", Type: "captcha", Duration: "-100ms"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.Replace([]model.Decision{{ID: "bad", Value: "192.0.2.1", Type: "ban", Duration: "oops"}}); err == nil {
		t.Fatal("invalid duration")
	}
	if d := c.Decisions(); len(d) != 1 || d[0].ID != "valid" {
		t.Fatal(d)
	}
}

func TestStreamIntegrity(t *testing.T) {
	var cache Cache
	good := `{"new":[{"id":9007199254740993,"value":"2001:db8::/48","scope":"Range","type":"ban"}],"deleted":null,"metadata":{"page":1}}`
	if err := cache.applyStream(strings.NewReader(good), true); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"null", "{}", `{"error":"bad key"}`, `{"new":[`, `{"deleted":{}}`, `{"new":[]}{}`, `{"new":[{"id":"..","value":"192.0.2.10","type":"ban"}]}`} {
		if err := cache.applyStream(strings.NewReader(bad), true); err == nil || !cache.has("9007199254740993") {
			t.Fatal("malformed stream changed cache", bad, err)
		}
	}
}
