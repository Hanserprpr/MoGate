package api

import (
	"encoding/json"
	"strings"
	"testing"

	"mogate/internal/model"
)

func TestOpenAppSecTokenLifecycle(t *testing.T) {
	f := setup(t)
	config := func() map[string]any {
		return f.call("GET", "/engines", "", 200)["openappsec"].(map[string]any)["config"].(map[string]any)
	}
	check := func(data map[string]any, secret string) {
		t.Helper()
		tier := "basic"
		if secret != "" {
			tier = "advanced"
		}
		if _, leaked := data["agent_token"]; leaked || data["token_configured"] != (secret != "") || data["model_tier"] != tier {
			t.Fatal("incorrect redaction or derived fields")
		}
	}
	check(config(), "")
	var saved model.OpenAppSecConfig
	for _, tc := range []struct{ body, secret string }{
		{`{"agent_token":"secret-one","token_configured":false,"model_tier":"basic"}`, "secret-one"},
		{`{"mode":"prevent"}`, "secret-one"},
		{`{"agent_token":"","clear_token":false}`, "secret-one"},
		{`{"agent_token":"secret-two"}`, "secret-two"},
		{`{"clear_token":true,"agent_token":"ignored"}`, ""},
		{`{"model_tier":"advanced","token_configured":true}`, ""},
	} {
		check(f.call("PUT", "/engines/openappsec", tc.body, 200), tc.secret)
		check(config(), tc.secret)
		if err := f.s.Store.Engine("openappsec", &saved); err != nil || saved.AgentToken != tc.secret {
			t.Fatalf("wrong persisted token or read error: %v", err)
		}
	}
	if saved.Mode != "prevent" || saved.ConfidenceThreshold != 0.75 {
		t.Fatal("partial update lost unrelated fields")
	}
}

func TestOpenAppSecTokenRedactedBackup(t *testing.T) {
	f := setup(t)
	f.call("PUT", "/engines/openappsec", `{"agent_token":"private-test-token"}`, 200)
	f.call("PUT", "/engines/openappsec", `{"clear_token":true,"mode":"invalid"}`, 400)
	backup := f.call("GET", backupExportPath, "", 200)
	for _, data := range []any{backup, f.call("GET", "/system/audit", "", 200), f.call("GET", "/engines", "", 200)} {
		b, err := json.Marshal(data)
		if err != nil || strings.Contains(string(b), "private-test-token") {
			t.Fatal("leaked secret or invalid response")
		}
	}
	f.restore(backup, "replace", 200)
	var saved model.OpenAppSecConfig
	if err := f.s.Store.Engine("openappsec", &saved); err != nil || saved.AgentToken != "private-test-token" {
		t.Fatalf("lost token after failed PUT or redacted restore: %v", err)
	}
}
