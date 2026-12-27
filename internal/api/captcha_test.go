package api

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func TestBusinessCCAndCaptchaRouting(t *testing.T) {
	f := setup(t)
	f.call("PUT", "/sites/site-1", `{"bot_challenge":{"mode":"invalid"}}`, 400)
	f.call("PUT", "/sites/site-1", `{"bot_challenge":{"mode":"captcha","enabled":true,"always_on":false}}`, 200)
	f.call("PUT", "/system/settings", `{"page_theme":"linear"}`, 200)
	raw := f.call("POST", "/rules/cc", `{"name":"business","action":"challenge","path_pattern":"/orders","max_requests":1,"window_seconds":30}`, 200)
	if raw["key_type"] != "ip" {
		t.Fatal(raw)
	}
	path := "/rules/cc/" + raw["id"].(string)
	f.call("PUT", path, `{"key_type":"header"}`, 400)
	f.call("PUT", path, `{"key_type":"invalid","key_name":"uid"}`, 400)
	f.call("PUT", path, `{"key_type":"query","key_name":"uid"}`, 200)
	items := f.call("GET", "/rules/cc", "", 200)["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["key_name"] != "uid" || items[0].(map[string]any)["key_type"] != "query" {
		t.Fatal(items)
	}
	f.visit("/orders?uid=one", "", "", nil, 200)
	f.visit("/orders?uid=two", "", "", nil, 200)
	res, body := f.visit("/orders?uid=one", "", "", nil, 429)
	match := regexp.MustCompile(`name="token" value="([^"]+)"`).FindStringSubmatch(body)
	if len(match) != 2 || res.Header.Get("X-MoGate-Engine") != "cc" || !strings.Contains(body, `class="linear captcha"`) || !strings.Contains(body, `action="/__mogate_captcha/verify"`) {
		t.Fatalf("captcha not served: %.300s", body)
	}
	proof := fmt.Sprintf(`{"token":%q,"answer":"invalid"}`, match[1])
	verify, _ := f.visit("/__mogate_captcha/verify", "", proof, nil, 403)
	if len(verify.Cookies()) != 0 {
		t.Fatal("issued invalid pass")
	}
	f.call("PUT", "/sites/site-1", `{"bot_challenge":{"always_on":true}}`, 200)
	res, body = f.visit("/other", "", "", nil, 429)
	if res.Header.Get("X-MoGate-Rule-ID") != "captcha-always" || !strings.Contains(body, "/__mogate_captcha/verify") {
		t.Fatal("wrong always-on challenge")
	}
}
