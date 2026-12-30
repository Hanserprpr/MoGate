package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestPreviewDLP(t *testing.T) {
	cfg := model.DefaultDLP()
	cfg.DetectEmail = true
	for _, tc := range []struct{ kind, src, want string }{
		{"phone", "电话 13812345678", "电话 138****5678"},
		{"id_card", "11010519491231002X", "110105********002X"},
		{"bank_card", "4111111111111111", "4111 **** **** 1111"},
		{"bank_card", "4111-1111-1111-1111", "4111 **** **** 1111"},
		{"email", "alice+tag@domain.com", "a***@domain.com"},
		{"secret", "AKIA1234567890ABCDEF", "[REDACTED]"},
		{"secret", "ghp_01234567890123456789", "[REDACTED]"},
		{"secret", "sk-01234567890123456789", "[REDACTED]"},
		{"secret", "-----BEGIN RSA PRIVATE KEY-----\nconfidential\n-----END RSA PRIVATE KEY-----\nnext", "[REDACTED]\nnext"},
		{"secret", "-----BEGIN PRIVATE KEY-----\nconfidential", "[REDACTED]"},
		{"stack_trace", "SQLSTATE[42S02] db.t missing", "[STACK TRACE REDACTED]"},
		{"stack_trace", "syntax error at or near x", "[STACK TRACE REDACTED]"},
		{"stack_trace", "goroutine 12 [running]", "[STACK TRACE REDACTED]"},
		{"stack_trace", "java.lang.NullPointerException: foo", "[STACK TRACE REDACTED]"},
		{"stack_trace", "Traceback (most recent call last):", "[STACK TRACE REDACTED]"},
	} {
		kinds, got, hits := PreviewDLP(tc.src, cfg)
		if !slices.Equal(kinds, []string{tc.kind}) || got != tc.want || hits != 1 {
			t.Errorf("%q produced %q %v (%d hits)", tc.src, got, kinds, hits)
		}
	}
	for _, src := range []string{"138123456789", "11010519491231002A", "110105194912310029", "4111111111111112", "0000000000000000", "sk-short"} {
		if kinds, got, hits := PreviewDLP(src, cfg); hits != 0 || got != src || len(kinds) != 0 {
			t.Errorf("false positive %q %q %v", src, got, kinds)
		}
	}
	kinds, _, hits := PreviewDLP("13812345678,13812345678,alice@example.com", cfg)
	if hits != 3 || len(kinds) != 2 || !slices.Contains(kinds, "phone") || !slices.Contains(kinds, "email") {
		t.Fatal(kinds, hits)
	}
}

func TestDLPProxyAndEncryption(t *testing.T) {
	m, sink := setup(t)
	const phone = "13812345678"
	const sample = "<p>" + phone + "</p>"
	compressed := gzipPayload(t, sample)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=UTF-8")
		w.Header().Set("ETag", `"stale"`)
		w.Header().Set("X-MoGate-DLP", "forged")
		w.Header().Set("Content-Encoding", "gzip")
		io.WriteString(w, compressed)
	}))
	defer up.Close()
	site := siteFor(t, up.URL)
	site.DLP = model.DefaultDLP()
	site.DLP.Enabled = true
	for _, tc := range []struct {
		action      string
		encrypt     bool
		mark, event string
		status      int
	}{
		{"mask", false, "masked", "observed", 200},
		{"mask", true, "masked", "observed", 200},
		{"block", true, "blocked", "blocked", 403},
	} {
		site.DLP.Action = tc.action
		site.DynamicEncrypt = model.DynamicEncryptConfig{Enabled: tc.encrypt, EncryptHTML: true}
		load(t, m, site)
		res, body := request(t, up.Client(), site, "app.local", "/dlp", "")
		if res.StatusCode != tc.status || res.Header.Get("X-MoGate-DLP") != tc.mark || res.Header.Get("ETag") != "" ||
			res.Header.Get("Content-Encoding") != "" || strings.Contains(body, phone) {
			t.Fatal(res.StatusCode, res.Header, body)
		}
		const masked = "<p>138****5678</p>"
		switch {
		case tc.action == "block":
			if !strings.Contains(body, "403") || res.Header.Get("X-MoGate-Dynamic-Protect") != "" {
				t.Fatal(body)
			}
		case tc.encrypt:
			checkPayload(t, body, masked)
		case body != masked:
			t.Fatal(body)
		}
		select {
		case e := <-sink.events:
			if e.Engine != "dlp" || e.AttackType != "DataLeak" || e.Action != tc.event || e.ID != res.Header.Get("X-MoGate-Event-ID") ||
				strings.Contains(e.RuleMsg+e.MatchedPayload+e.RawRequest, phone) {
				t.Fatalf("wrong DLP event: %+v", e)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("no DLP event")
		}
	}
	if got, want := m.DLPStats(), (model.DLPStats{Inspected: 3, Masked: 2, Blocked: 1}); got != want {
		t.Fatalf("counters across reloads: got %+v, want %+v", got, want)
	}
}

func TestDLPRangeRequests(t *testing.T) {
	m, _ := setup(t)
	const secret = "AKIA1234567890ABCDEF"
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("ETag", `"v1"`)
		if r.URL.Path == "/protected" {
			if r.Header.Values("Range") != nil || r.Header.Values("If-Range") != nil {
				t.Errorf("origin received range headers: %v", r.Header)
			}
		} else if r.Header.Get("Range") != "bytes=0-7" || r.Header.Get("If-Range") != `"v1"` {
			t.Errorf("lost range headers: %v", r.Header)
		}
		http.ServeContent(w, r, "key.txt", time.Time{}, strings.NewReader(secret))
	}))
	defer up.Close()
	site := siteFor(t, up.URL)
	site.DLP = model.DefaultDLP()
	site.DLP.Action = "mask"
	for _, tc := range []struct {
		mode, path string
		enabled    bool
		status     int
		body, mark string
	}{
		{"protect", "/protected", true, 200, "[REDACTED]", "masked"},
		{"bypass", "/bypass", true, 206, secret[:8], ""},
		{"protect", "/disabled", false, 206, secret[:8], ""},
	} {
		site.Mode, site.DLP.Enabled = tc.mode, tc.enabled
		load(t, m, site)
		r := httptest.NewRequest("GET", "http://app.local"+tc.path, nil)
		r.Header.Set("Range", "bytes=0-7")
		r.Header.Set("If-Range", `"v1"`)
		w := httptest.NewRecorder()
		m.serve(endpoint{port: site.ListenPort}, w, r)
		if w.Code != tc.status || w.Body.String() != tc.body || w.Header().Get("X-MoGate-DLP") != tc.mark {
			t.Fatal(tc, w.Code, w.Header(), w.Body.String())
		}
	}
	if got := m.DLPStats(); got != (model.DLPStats{Inspected: 1, Masked: 1}) {
		t.Fatal(got)
	}
}

func TestDLPStrictPartialResponse(t *testing.T) {
	m, sink := setup(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		if r.URL.Path == "/status" {
			w.WriteHeader(http.StatusPartialContent)
		} else {
			w.Header().Set("Content-Range", "bytes 0-7/20")
		}
		io.WriteString(w, "AKIA1234")
	}))
	defer up.Close()
	site := siteFor(t, up.URL)
	site.DLP = model.DLPConfig{Enabled: true, StrictMode: true, Action: "mask", DetectSecrets: true}
	load(t, m, site)
	for _, path := range []string{"/status", "/header"} {
		resp, body := request(t, up.Client(), site, "app.local", path, "")
		if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-MoGate-DLP") != "blocked-strict" ||
			resp.Header.Get("Content-Range") != "" || body != dlpStrictBlockPage {
			t.Fatal(path, resp.StatusCode, resp.Header, body)
		}
		select {
		case e := <-sink.events:
			if e.Engine != "dlp" || e.Action != "blocked" || e.StatusCode != http.StatusForbidden {
				t.Fatal(e)
			}
		default:
			t.Fatal("missing partial response audit event")
		}
	}
	if got := m.DLPStats(); got != (model.DLPStats{Blocked: 2, StrictBlocked: 2}) {
		t.Fatal(got)
	}
}

func TestDLPGuardAndReplay(t *testing.T) {
	cfg := model.DefaultDLP()
	cfg.Enabled = true
	large := "13812345678" + strings.Repeat(" ", protectLimit)
	for _, tc := range []struct{ wire, encoding, media, mark string }{
		{large, "", "text/plain", "truncated"},
		{gzipPayload(t, large), "gzip", "text/plain", "truncated"},
		{"invalid", "gzip", "application/json", "skipped-encoding"},
		{gzipPayload(t, "safe"), "gzip", "application/json", ""},
		{"13812345678", "br", "application/json", "skipped-encoding"},
		{"13812345678", "", "application/octet-stream", ""},
		{"13812345678", "", "text/event-stream", ""},
	} {
		resp := &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(tc.wire)), ContentLength: -1}
		resp.Header.Set("Content-Type", tc.media)
		resp.Header.Set("Content-Encoding", tc.encoding)
		types, err := applyDLP(resp, cfg)
		var want []string
		if tc.mark == "truncated" {
			want = []string{"truncated"}
		}
		if err != nil || !slices.Equal(types, want) || resp.Header.Get("X-MoGate-DLP") != tc.mark {
			t.Fatal(err, types, resp.Header)
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(data) != tc.wire {
			t.Fatal("did not replay skipped response", err)
		}
	}
}

func TestDLPEncoding(t *testing.T) {
	for value, want := range map[string]string{"": "identity", "br, zstd": "br", "br, gzip;q=0": "br", "GZip; q=0.5, br": "br", "br;q=0, zstd": "zstd", "zstd;q=0": "identity", "gzip, deflate, br": "gzip"} {
		h := make(http.Header)
		h.Set("Accept-Encoding", value)
		limitDLPEncoding(h)
		if h.Get("Accept-Encoding") != want {
			t.Errorf("%q: %q", value, h.Get("Accept-Encoding"))
		}
	}
}

func TestDLPPlatformSecrets(t *testing.T) {
	cfg := model.DLPConfig{DetectSecrets: true}
	for _, key := range []string{
		"sk-ant-api03-aB12_A1-bC23_dEfG45678", "sk-proj-abcDEF_1234567890-abcd",
		"AIza" + strings.Repeat("abC1_", 7), "sbp_" + strings.Repeat("a09f", 10),
		"sk_live_abcDEF1234567890abcdef", "rk_live_1234567890abcdefghij",
		"ghp_1234567890abcdefghij", "github_pat_abcDEF_1234567890abcde", "xoxb-1234567890-aBc",
	} {
		kinds, got, hits := PreviewDLP("="+key+"!", cfg)
		if hits != 1 || !slices.Equal(kinds, []string{"secret"}) || got != "=[REDACTED]!" {
			t.Errorf("%s: %s %v %d", key, got, kinds, hits)
		}
	}
	for _, example := range []string{"sk-xxxxxxxxxxxxxxxxxxxx", "sk-proj-aaaaaaaaaaaaaaaaaaaa", "sk-test-12345678901234567890", "sk-your-api-key-here-12345", "sk-example-12345678901234567890", "sk-placeholder-12345678901234567890", "sk-demo-12345678901234567890"} {
		if kinds, got, hits := PreviewDLP(example, cfg); hits != 0 || len(kinds) != 0 || got != example {
			t.Errorf("placeholder %q: %s %v %d", example, got, kinds, hits)
		}
	}
}

func TestDLPScope(t *testing.T) {
	const key = "sk-proj-aBcDeF1234567890_xYz"
	for _, tc := range []struct {
		status             int
		errorsOnly         bool
		path, action, mark string
	}{
		{200, true, "/api/chat", "mask", ""},
		{399, true, "/api/chat", "block", ""},
		{400, true, "/api/chat", "mask", "masked"},
		{500, true, "/api/chat", "block", "blocked"},
		{500, true, "/api/token/list", "block", ""},
		{200, false, "/api/token/list", "mask", ""},
		{200, false, "/api/chat", "mask", "masked"},
	} {
		cfg := model.DLPConfig{Enabled: true, DetectSecrets: true, Action: tc.action, ErrorsOnly: tc.errorsOnly, ExcludePaths: []string{"/static/", "/api/token"}}
		original := io.NopCloser(strings.NewReader(key))
		resp := &http.Response{Request: httptest.NewRequest("GET", tc.path, nil), StatusCode: tc.status, Header: make(http.Header), Body: original}
		var m Manager
		kinds, err := applyDLP(resp, cfg, &m.dlpStats)
		if err != nil || resp.Header.Get("X-MoGate-DLP") != tc.mark {
			t.Fatal(tc, err, resp.Header)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if tc.mark == "" {
			if resp.Body != original || string(body) != key || kinds != nil || m.DLPStats() != (model.DLPStats{}) {
				t.Fatal("skipped response changed", tc)
			}
		} else if !slices.Equal(kinds, []string{"secret"}) || tc.mark == "masked" && string(body) != "[REDACTED]" || tc.mark == "blocked" && (resp.StatusCode != 403 || string(body) != dlpBlockPage) {
			t.Fatal(tc, kinds, string(body))
		}
	}
}

func TestBlockHeaderPrivacy(t *testing.T) {
	for _, hide := range []bool{true, false} {
		for _, self := range []bool{true, false} {
			w := httptest.NewRecorder()
			w.Header().Set("X-MoGate-Engine", "stale")
			w.Header().Set("X-MoGate-Rule-ID", "stale")
			blockHeaders(w, model.Settings{HideEngineHeaders: hide}, model.AttackEvent{ID: "evt", Engine: "vibeguard", RuleID: "vibe-ai-bot", SelfTest: self})
			h := w.Header()
			engine, rule := "vibeguard", "vibe-ai-bot"
			if hide && !self {
				engine, rule = "", ""
			}
			if h.Get("X-MoGate-Event-ID") != "evt" || h.Get("X-MoGate-Engine") != engine || h.Get("X-MoGate-Rule-ID") != rule {
				t.Fatal(h)
			}
		}
	}
}

func TestDLPHeaderPrivacy(t *testing.T) {
	m, _ := setup(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "13812345678") }))
	defer up.Close()
	site := siteFor(t, up.URL)
	site.DLP = model.DefaultDLP()
	site.DLP.Enabled = true
	load(t, m, site)
	settings := *m.settings.Load()
	settings.HideEngineHeaders = true
	if err := m.SetSettings(settings); err != nil {
		t.Fatal(err)
	}
	res, body := request(t, up.Client(), site, "app.local", "/dlp", "")
	if body != "138****5678" || res.Header.Get("X-MoGate-DLP") != "" || res.Header.Get("X-MoGate-Event-ID") == "" || res.Header.Get("X-MoGate-Engine") != "" || res.Header.Get("X-MoGate-Rule-ID") != "" {
		t.Fatal(body, res.Header)
	}
}

func TestVibeGuardChallengeHeaderPrivacy(t *testing.T) {
	m, _ := setup(t)
	site := siteFor(t, "http://127.0.0.1:1")
	site.VibeGuard = model.DefaultVibeGuard()
	site.VibeGuard.AIBotPolicies.Training = "challenge"
	site.VibeGuard.Enabled = true
	if err := m.pipeline.Reload(model.Policy{}); err != nil {
		t.Fatal(err)
	}
	load(t, m, site)
	settings := *m.settings.Load()
	settings.HideEngineHeaders = true
	if err := m.SetSettings(settings); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, remote string
		status       int
		marked       bool
		visible      bool
	}{
		{"/swagger", "127.0.0.1:1234", 403, false, false},
		{"/", "127.0.0.1:1234", 429, false, false},
		{"/__mogate_selftest__", "192.0.2.1:1234", 429, false, false},
		{"/__mogate_selftest__", "127.0.0.1:1234", 429, false, false},
		{"/__mogate_selftest__", "127.0.0.1:1234", 429, true, true},
	} {
		r := httptest.NewRequest("GET", "http://app.local"+tc.path, nil)
		r.RemoteAddr = tc.remote
		r.Header.Set("X-MoGate-Self-Test", "1")
		if tc.marked {
			defer m.MarkSelfTest(r, site.ID, "scanner")()
		}
		r.Header.Set("User-Agent", "GPTBot")
		w := httptest.NewRecorder()
		m.serve(endpoint{port: site.ListenPort}, w, r)
		h := w.Result().Header
		if w.Code != tc.status || h.Get("X-MoGate-Event-ID") == "" || (h.Get("X-MoGate-Engine") != "") != tc.visible || (h.Get("X-MoGate-Rule-ID") != "") != tc.visible {
			t.Fatal(tc, w.Code, h)
		}
	}
}

func TestDLPLimitAndSettingsDefaults(t *testing.T) {
	var site model.Site
	if err := json.Unmarshal([]byte(`{"dlp":{"enabled":true,"action":"block","detect_email":true}}`), &site); err != nil {
		t.Fatal(err)
	}
	model.NormalizeSite(&site)
	if site.DLP.MaxBodyKB != 2048 || site.DLP.StrictMode || site.DLP.Action != "block" || !site.DLP.DetectEmail {
		t.Fatal(site.DLP)
	}
	for _, kb := range []int{-1, 0, 63, 64, 2048, 10240, 10241} {
		site.DLP = model.DLPConfig{MaxBodyKB: kb, StrictMode: true}
		model.NormalizeSite(&site)
		if !site.DLP.StrictMode || (kb != 0 && site.DLP.MaxBodyKB != kb) {
			t.Fatal("unexpected normalization", kb, site.DLP)
		}
		site.DLP.MaxBodyKB = kb
		valid := kb == 0 || (kb >= 64 && kb <= 10240)
		if err := validateSitePolicies(site); (err == nil) != valid {
			t.Fatal(kb, err)
		}
	}
	var settings model.Settings
	if err := json.Unmarshal([]byte(`{"cluster":{"tls_client_key_set":true},"alert_on_attack":true}`), &settings); err != nil {
		t.Fatal(err)
	}
	model.NormalizeSettings(&settings)
	if settings.Cluster.TLSClientKeySet || settings.Cluster.TLSEnabled || settings.AlertOnVibeBan ||
		settings.AlertOnCertExpiry == nil || !*settings.AlertOnCertExpiry || settings.AlertBurstThreshold != 1 ||
		settings.AlertBurstWindowSec != 60 || settings.AlertAttackTypes == nil || len(settings.AlertAttackTypes) != 0 {
		t.Fatal("wrong defaults for existing settings")
	}
	settings.Cluster.TLSClientKey = "test"
	settings.AlertOnCertExpiry = new(false)
	settings.AlertBurstThreshold, settings.AlertBurstWindowSec = 5, 120
	settings.AlertAttackTypes = []string{"DataLeak"}
	model.NormalizeSettings(&settings)
	if !settings.Cluster.TLSClientKeySet || *settings.AlertOnCertExpiry || settings.AlertBurstThreshold != 5 ||
		settings.AlertBurstWindowSec != 120 || !slices.Equal(settings.AlertAttackTypes, []string{"DataLeak"}) {
		t.Fatal("explicit settings lost")
	}
}

func TestDLPBodyBoundaries(t *testing.T) {
	const limit = 64 << 10
	cfg := model.DLPConfig{Enabled: true, MaxBodyKB: 64, DetectPhone: true, Action: "mask"}
	for _, encoding := range []string{"identity", "gzip"} {
		for _, size := range []int{limit - 1, limit, limit + 1} {
			t.Run(encoding+"-"+strconv.Itoa(size), func(t *testing.T) {
				const phone = "13812345678"
				prefix := strings.Repeat(" ", size-len(phone))
				wire := prefix + phone
				if encoding == "gzip" {
					wire = gzipPayload(t, wire)
				}
				resp := &http.Response{
					StatusCode: 200, Header: make(http.Header),
					ContentLength: -1, Body: io.NopCloser(strings.NewReader(wire)),
				}
				resp.Header.Set("Content-Encoding", encoding)
				resp.Header.Set("Content-Type", "application/problem+json")
				var m Manager
				types, err := applyDLP(resp, cfg, &m.dlpStats)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				data, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatal(err)
				}
				if size <= limit {
					if !slices.Equal(types, []string{"phone"}) || string(data) != prefix+"138****5678" ||
						m.DLPStats() != (model.DLPStats{Inspected: 1, Masked: 1}) || resp.Header.Get("Content-Encoding") != "" {
						t.Fatal(types, m.DLPStats(), resp.Header)
					}
				} else if !slices.Equal(types, []string{"truncated"}) || string(data) != wire ||
					m.DLPStats() != (model.DLPStats{Truncated: 1}) || resp.Header.Get("Content-Encoding") != encoding ||
					resp.Header.Get("X-MoGate-DLP") != "truncated" {
					t.Fatal(types, m.DLPStats(), resp.Header)
				}
			})
		}
	}
}

func TestDLPConcurrentStats(t *testing.T) {
	var m Manager
	var wg sync.WaitGroup
	const rounds = 16
	cfg := model.DLPConfig{Enabled: true, MaxBodyKB: 64, StrictMode: true, Action: "mask", DetectPhone: true}
	for range rounds {
		for _, kind := range []string{"mask", "oversized", "encoding"} {
			wg.Go(func() {
				resp := &http.Response{
					StatusCode: 200, Header: make(http.Header),
					Body: io.NopCloser(strings.NewReader("13812345678")),
				}
				switch kind {
				case "oversized":
					// The declared length alone must reject before reading.
					resp.ContentLength = (64 << 10) + 1
				case "encoding":
					resp.Header.Set("Content-Encoding", "unknown")
				}
				if _, err := applyDLP(resp, cfg, &m.dlpStats); err != nil {
					t.Error(err)
				}
				resp.Body.Close()
				if m.DLPStats().Inspected > rounds {
					t.Error("overcounted inspections")
				}
			})
		}
	}
	wg.Wait()
	want := model.DLPStats{
		Inspected: rounds, Masked: rounds, Truncated: rounds, SkippedEncoding: rounds,
		Blocked: 2 * rounds, StrictBlocked: 2 * rounds,
	}
	if got := m.DLPStats(); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestDLPCoverageAudit(t *testing.T) {
	large := strings.Repeat(" ", 64<<10) + "sensitive"
	compressed := gzipPayload(t, large)
	for _, tc := range []struct {
		name, wire, encoding string
		strict, hide         bool
		mark, rule           string
		stats                model.DLPStats
	}{
		{"clean", "safe", "", false, false, "", "", model.DLPStats{Inspected: 1}},
		{"large", large, "", false, false, "truncated", "dlp-truncated", model.DLPStats{Truncated: 1}},
		{"hidden", large, "", false, true, "", "dlp-truncated", model.DLPStats{Truncated: 1}},
		{"large-strict", large, "", true, false, "blocked-strict", "dlp-strict-limit", model.DLPStats{Truncated: 1, StrictBlocked: 1, Blocked: 1}},
		{"gzip-strict", compressed, "gzip", true, false, "blocked-strict", "dlp-strict-limit", model.DLPStats{Truncated: 1, StrictBlocked: 1, Blocked: 1}},
		{"unsupported", "sensitive", "unknown", false, false, "skipped-encoding", "", model.DLPStats{SkippedEncoding: 1}},
		{"unsupported-strict", "sensitive", "unknown", true, false, "blocked-strict", "dlp-strict-encoding", model.DLPStats{SkippedEncoding: 1, StrictBlocked: 1, Blocked: 1}},
		{"corrupt-strict", "sensitive", "gzip", true, true, "", "dlp-strict-encoding", model.DLPStats{SkippedEncoding: 1, StrictBlocked: 1, Blocked: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, sink := setup(t)
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				w.Header().Set("Content-Length", strconv.Itoa(len(tc.wire)))
				w.Header().Set("Set-Cookie", "origin=sensitive")
				if tc.encoding != "" {
					w.Header().Set("Content-Encoding", tc.encoding)
				}
				io.WriteString(w, tc.wire)
			}))
			defer up.Close()
			site := siteFor(t, up.URL)
			site.DLP = model.DLPConfig{Enabled: true, Action: "mask", MaxBodyKB: 64, StrictMode: tc.strict}
			site.DynamicEncrypt = model.DynamicEncryptConfig{Enabled: tc.strict, EncryptHTML: true}
			if err := m.SetSettings(model.Settings{HideEngineHeaders: tc.hide}); err != nil {
				t.Fatal(err)
			}
			load(t, m, site)
			res, body := request(t, up.Client(), site, "app.local", "/audit", "")
			if got := m.DLPStats(); got != tc.stats || res.Header.Get("X-MoGate-DLP") != tc.mark {
				t.Fatal(got, res.Header)
			}
			action := "observed"
			if tc.stats.Blocked != 0 {
				action = "blocked"
				if res.StatusCode != 403 || body != dlpStrictBlockPage || res.Header.Get("Set-Cookie") != "" ||
					res.Header.Get("Content-Encoding") != "" || res.Header.Get("X-MoGate-Dynamic-Protect") != "" {
					t.Fatal("strict block leaked origin content or headers", res.StatusCode, res.Header)
				}
			} else if res.StatusCode != 200 || body != tc.wire || res.Header.Get("Content-Encoding") != tc.encoding {
				t.Fatal("pass-through changed origin response", res.StatusCode, res.Header)
			}
			if tc.rule == "" {
				if res.Header.Get("X-MoGate-Event-ID") != "" || len(sink.events) != 0 {
					t.Fatal("unexpected event", res.Header)
				}
				return
			}
			select {
			case e := <-sink.events:
				if e.Engine != "dlp" || e.AttackType != "DataLeak" || e.RuleID != tc.rule || e.Action != action ||
					e.StatusCode != res.StatusCode || e.ID != res.Header.Get("X-MoGate-Event-ID") ||
					strings.Contains(e.RuleMsg+e.RawRequest+e.MatchedPayload, "sensitive") {
					t.Fatalf("unexpected event: %+v", e)
				}
				if tc.rule == "dlp-truncated" && e.RuleMsg != "响应体积超出 DLP 检测上限，未完整扫描" {
					t.Fatal(e.RuleMsg)
				}
			case <-time.After(time.Second):
				t.Fatal("missing DLP event")
			}
		})
	}
}

func TestRobotsChallengeScope(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer upstream.Close()
	m, _ := setup(t)
	site := siteFor(t, upstream.URL)
	site.VibeGuard = model.DefaultVibeGuard()
	site.VibeGuard.Enabled = true
	site.VibeGuard.AdaptiveBan = false
	if err := m.pipeline.Reload(model.Policy{}); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"pow", "captcha"} {
		site.BotChallenge = model.BotChallengeConfig{Enabled: true, AlwaysOn: true, Mode: mode, Difficulty: 16, TTLSec: 300}
		load(t, m, site)
		for _, tc := range []struct {
			method, target, ua string
			code               int
		}{
			{"GET", "/robots.txt", "Scrapy", 204}, {"HEAD", "/robots.txt", "Scrapy", 204},
			{"GET", "/robots.txt?x=1", "Mozilla", 204}, {"GET", "/robots.txt", "GPTBot", 403},
			{"GET", "/robots.txt/", "Scrapy", 429}, {"GET", "/Robots.txt", "Mozilla", 429},
			{"GET", "/robots%2Etxt", "Scrapy", 429}, {"POST", "/robots.txt", "Scrapy", 429},
			{"GET", "/", "OAI-SearchBot", 429}, {"GET", "/.env", "OAI-SearchBot", 403},
		} {
			r := httptest.NewRequest(tc.method, "http://app.local"+tc.target, nil)
			r.Header.Set("User-Agent", tc.ua)
			w := httptest.NewRecorder()
			m.serve(endpoint{port: site.ListenPort}, w, r)
			if w.Code != tc.code || tc.code == 204 && w.Header().Get("Set-Cookie") != "" {
				t.Errorf("%s %+v got %d %v", mode, tc, w.Code, w.Header())
			}
		}
	}
}
