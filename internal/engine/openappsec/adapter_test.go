package openappsec

import (
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mogate/internal/model"
)

const webhook = `{"source_ip":"::ffff:192.0.2.1","path":"/cart","confidence":0.8,"id":"fake","engine":"fake","headers":{"Authorization":"secret"},"raw_request":"secret"}`
const agentLog = `{"eventName":"Web Request","eventData":{"assetId":"demo","assetName":"Demo","sourceIP":"192.0.2.2","httpSourceId":"untrusted","httpHostName":"demo.local","httpMethod":"GET","httpUriPath":"/search","httpUriQuery":"q=sample","securityAction":"Prevent","ruleId":"policy","ruleName":"example","waapIncidentType":"Web Attack","matchedSample":"sample","eventConfidence":"Very High","waapFinalScore":999}}`

func TestWebhook(t *testing.T) {
	var a Adapter
	ingest := func(body string) (model.AttackEvent, error) {
		return a.Ingest(httptest.NewRequest("POST", "/", strings.NewReader(body)))
	}
	if _, err := ingest(webhook); !errors.Is(err, ErrDisabled) || a.Status() != "disabled" {
		t.Fatal(err, a.Status())
	}
	cfg := model.OpenAppSecConfig{Enabled: true, Mode: "detect", ConfidenceThreshold: .8}
	a.Reload(cfg)
	event, err := ingest(webhook)
	if err != nil || event.ClientIP != "192.0.2.1" || event.Action != "observed" || event.StatusCode != 200 || event.MLScore != .8 || event.URI != "/cart" || event.ID == "fake" || event.Engine != "openappsec" || len(event.Headers) != 0 || event.RawRequest != "" || a.Status() != "standby" {
		t.Fatal(event, err)
	}
	if event, err := ingest(agentLog); err != nil || event.Action != "observed" {
		t.Fatal(event, err)
	}
	cfg.Mode = "prevent"
	a.Reload(cfg)
	for _, body := range []string{webhook, agentLog} {
		if e, err := ingest(body); err != nil || e.Action != "blocked" || e.StatusCode != 403 {
			t.Fatal(e, err)
		}
	}
	event, err = ingest(strings.Replace(agentLog, "Prevent", "Detect", 1))
	if err != nil || event.ClientIP != "192.0.2.2" || event.MLScore != 1 || event.Action != "observed" || event.RuleID != "policy" || event.Method != "GET" || event.URI != "/search" || event.Host != "demo.local" || event.MatchedPayload != "sample" || event.SiteID != "demo" || event.RuleMsg != "example" || event.AttackType != "Web Attack" {
		t.Fatal(event, err)
	}
	event, err = ingest(strings.Replace(agentLog, `"eventConfidence":"Very High",`, "", 1))
	if err != nil || event.MLScore != .999 {
		t.Fatal(event, err)
	}
	for _, body := range []string{strings.Replace(agentLog, "Very High", "Medium", 1), strings.Replace(agentLog, "Prevent", "Accept", 1), `{"client_ip":"::1","ml_score":0.79}`} {
		if _, err := ingest(body); !errors.Is(err, ErrFiltered) {
			t.Fatal(err)
		}
	}
	for _, body := range []string{`{}`, `{"source_ip":"bad"}`, `{"client_ip":"::1","ml_score":2}`, webhook + webhook, webhook + strings.Repeat(" ", maxAlert), strings.Replace(agentLog, "Very High", "unknown", 1)} {
		if _, err := ingest(body); err == nil || errors.Is(err, ErrFiltered) {
			t.Fatal(err)
		}
	}
}

func appendLog(t *testing.T, path, body string) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(body); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestTailLifecycle(t *testing.T) {
	var a Adapter
	defer a.Close()
	cfg := model.OpenAppSecConfig{Enabled: true, Mode: "detect", ConfidenceThreshold: .75}
	events := make(chan model.AttackEvent, 16)
	expect := func(ip, action string) {
		t.Helper()
		select {
		case e := <-events:
			if e.ClientIP != ip || e.Action != action {
				t.Fatalf("unexpected log entry %+v", e)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("missing entry", ip, a.Status())
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a.Start(ctx, func(e model.AttackEvent) { events <- e })
	path := filepath.Join(t.TempDir(), "alerts.log")
	cfg.LogIngestPath = path
	appendLog(t, path, webhook+"\n")
	a.Reload(cfg)
	if a.Status() != "running" {
		t.Fatal(a.Status())
	}
	appendLog(t, path, "bad\n"+strings.Repeat("x", maxAlert+1)+"\n"+strings.Replace(webhook, "0.8", "0.1", 1)+"\n"+agentLog[:24])
	time.Sleep(350 * time.Millisecond)
	cfg.Mode = "prevent"
	a.Reload(cfg)
	appendLog(t, path, agentLog[24:]+"\n")
	expect("192.0.2.2", "blocked")
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	appendLog(t, path, webhook+"\n")
	expect("192.0.2.1", "blocked")
	if err := os.WriteFile(path, []byte(agentLog+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	expect("192.0.2.2", "blocked")
	cfg.LogIngestPath = path + ".worker*"
	a.Reload(cfg)
	if a.Status() != "standby" {
		t.Fatal(a.Status())
	}
	appendLog(t, path+".worker1", webhook+"\n")
	expect("192.0.2.1", "blocked")
	appendLog(t, path+".worker2", agentLog+"\n")
	expect("192.0.2.2", "blocked")
	cfg.Enabled = false
	a.Reload(cfg)
	if a.Status() != "disabled" {
		t.Fatal(a.Status())
	}
	cfg.Enabled = true
	a.Reload(cfg)
	cancel()
	a.Close()
	if len(events) != 0 || a.Status() != "standby" {
		t.Fatal("events replayed or tailer still running", len(events), a.Status())
	}
}

func TestNoFeedbackLoopOrQuerySecrets(t *testing.T) {
	cfg := model.OpenAppSecConfig{Enabled: true, Mode: "prevent"}
	if _, err := normalize([]byte(`{"client_ip":"192.0.2.1","source":"mogate","engine":"openappsec","severity":"high"}`), &cfg); err == nil {
		t.Fatal("accepted CrowdSec feedback without a score")
	}
	if e, err := normalize([]byte(`{"client_ip":"192.0.2.1","uri":"/?token=secret","ml_score":0,"confidence":1}`), &cfg); err != nil || e.URI != "/" || e.MLScore != 0 {
		t.Fatal(e, err)
	}
	payload := strings.Replace(agentLog, `"matchedSample"`, `"matchedParameter":"password","matchedSample"`, 1)
	if e, err := normalize([]byte(payload), &cfg); err != nil || e.MatchedPayload != "[redacted]" {
		t.Fatal(e, err)
	}
}
