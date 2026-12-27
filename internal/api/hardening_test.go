package api

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTOTPRFC6238AndProvisioningQR(t *testing.T) {
	// RFC 6238 Appendix B SHA-1 vectors ("12345678901234567890"), truncated to six digits.
	secret := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
	for at, code := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		for _, delta := range []int64{-60, -30, 0, 30, 60} {
			if validTOTP(secret, code, time.Unix(at+delta, 0)) != (delta >= -30 && delta <= 30) {
				t.Fatalf("time %d offset %d", at, delta)
			}
		}
	}
	if validTOTP(secret, "28708", time.Unix(59, 0)) || validTOTP("bad", "287082", time.Unix(59, 0)) {
		t.Fatal("invalid TOTP accepted")
	}
	// This exact sample was independently decoded with Core Image's QR detector.
	svg, err := qrSVG("otpauth://totp/MoGate:admin?secret=" + secret + "&issuer=MoGate&digits=6&period=30")
	if digest := fmt.Sprintf("%x", sha256.Sum256([]byte(svg))); err != nil || digest != "4f3659780c2076faff7d2013ec2dd3575a64b4eb529f2662113429735d199579" {
		t.Fatal(digest, err)
	}
	if _, err := qrSVG(strings.Repeat("A", 135)); err == nil {
		t.Fatal("oversized QR accepted")
	}
}

func TestTOTPEnrollmentLoginAndDisable(t *testing.T) {
	f := setup(t)
	if f.call("GET", "/auth/2fa/status", "", 200)["enabled"] != false {
		t.Fatal("enabled by default")
	}
	setup := f.call("POST", "/auth/2fa/setup", "", 200)
	secret := setup["secret"].(string)
	key, err := totpEncoding.DecodeString(secret)
	if err != nil || len(key) != 20 || !strings.Contains(setup["otpauth_url"].(string), "secret="+secret) || !strings.HasPrefix(setup["qr_svg"].(string), "<svg") {
		t.Fatal("provisioning response")
	}
	code := totp(key, time.Now().Unix()/30)
	enable := fmt.Sprintf(`{"secret":%q,"code":%q}`, secret, code)
	f.call("POST", "/auth/2fa/enable", fmt.Sprintf(`{"secret":%q,"code":"bad"}`, secret), 400)
	f.call("POST", "/auth/2fa/enable", enable, 200)
	f.call("POST", "/auth/2fa/setup", "", 400)
	f.call("POST", "/auth/2fa/enable", enable, 400)
	if f.call("GET", "/auth/2fa/status", "", 200)["enabled"] != true {
		t.Fatal("disabled after setup")
	}
	f.token = ""
	result := f.call("POST", "/auth/login", testLogin, 200)
	if len(result) != 1 || result["requires_2fa"] != true {
		t.Fatal("premature login")
	}
	f.call("POST", "/auth/login", `{"username":"admin","password":"`+testAdminPassword+`","totp_code":"bad"}`, 401)
	result = f.call("POST", "/auth/login", fmt.Sprintf(`{"username":"admin","password":"`+testAdminPassword+`","totp_code":%q}`, code), 200)
	f.token = result["token"].(string)
	f.call("POST", "/auth/2fa/disable", fmt.Sprintf(`{"password":"wrong","code":%q}`, code), 401)
	f.call("POST", "/auth/2fa/disable", `{"password":"`+testAdminPassword+`","code":"bad"}`, 401)
	f.call("POST", "/auth/2fa/disable", fmt.Sprintf(`{"password":"`+testAdminPassword+`","code":%q}`, code), 200)
	u, err := f.s.Store.User("admin")
	if err != nil || u.TOTPEnabled || u.TOTPSecret != "" {
		t.Fatal("TOTP not erased")
	}
	audit := f.call("GET", "/system/audit", "", 200)
	raw, _ := json.Marshal([]any{audit, result})
	if strings.Contains(string(raw), secret) || !strings.Contains(string(raw), "auth.2fa.enable") || !strings.Contains(string(raw), "auth.2fa.disable") {
		t.Fatal("secret leaked or audit missing")
	}
	if f.call("POST", "/auth/login", testLogin, 200)["token"] == nil {
		t.Fatal("login after disable")
	}
}

func TestLoginLockoutAndReset(t *testing.T) {
	f := setup(t)
	const good = testLogin
	const wrong = `{"username":"admin","password":"wrong"}`
	f.call("POST", "/auth/login", wrong, 401)
	f.call("POST", "/auth/login", good, 200)
	for range 4 {
		f.call("POST", "/auth/login", wrong, 401)
	}
	f.call("POST", "/auth/login", wrong, 429)
	probe := func(peer string, status int) {
		r := httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader(good))
		r.RemoteAddr = peer
		w := httptest.NewRecorder()
		f.s.ServeHTTP(w, r)
		if w.Code != status || status == 429 && !strings.Contains(w.Body.String(), "登录失败次数过多，请在 ") {
			t.Fatal(w.Code)
		}
	}
	probe("192.0.2.1:2222", 429)
	probe("192.0.2.2:2222", 200)
	f.call("POST", "/auth/login", `{"username":"other","password":"wrong"}`, 401)
}

func TestAdminAllowlistAndGuard(t *testing.T) {
	f := setup(t)
	f.call("PUT", "/system/settings", `{"admin_allow_ips":["192.0.2.0/42"]}`, 400)
	f.call("PUT", "/system/settings", `{"admin_allow_ips":["127.0.0.1/32"]}`, 400)
	f.call("PUT", "/system/settings", `{"admin_allow_ips":["192.0.2.0/24","::1/128"],"max_conns_per_ip":0}`, 200)
	if err := f.s.Reload(); err != nil {
		t.Fatal(err)
	}
	if v := f.call("GET", "/system/settings", "", 200); v["max_conns_per_ip"] != float64(0) {
		t.Fatal(v)
	}
	for path, status := range map[string]int{"/api/v1/health": 200, "/internal/echo": 200, "/api/v1/system/settings": 403, "/api/v1/auth/login": 403} {
		method := "GET"
		if strings.HasSuffix(path, "login") {
			method = "POST"
		}
		r := httptest.NewRequest(method, path, nil)
		r.RemoteAddr = "203.0.113.1:2222"
		r.Header.Set("X-Forwarded-For", "192.0.2.1")
		w := httptest.NewRecorder()
		f.s.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatal(path, w.Code)
		}
	}
	f.call("PUT", "/system/settings", `{"admin_allow_ips":[]}`, 200)
}

func TestAggregatedBlockPageLinks(t *testing.T) {
	f := setup(t)
	f.call("POST", "/rules/custom", `{"name":"test flood","site_id":"site-1","conditions":[{"field":"uri","operator":"prefix","value":"/repeat"}]}`, 200)
	id := f.probe("/repeat?item=1", 403)
	f.call("GET", "/events/"+id, "", 200)
	if other := f.probe("/repeat?item=2", 403); other != id {
		t.Fatal("block page references noncanonical ID")
	}
	if hit := f.call("GET", "/events/"+id, "", 200); hit["repeat_count"] != float64(2) || hit["uri"] != "/repeat?item=1" {
		t.Fatal(hit)
	}
	if kpi := f.call("GET", "/dashboard/overview", "", 200)["kpi"].(map[string]any); kpi["blocked_requests"] != float64(2) {
		t.Fatal(kpi)
	}
}
