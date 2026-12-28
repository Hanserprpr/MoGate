package config

import (
	"os"
	"strings"
	"testing"
)

func clearAdminEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"MOGATE_ADMIN_TLS_SELF_SIGNED", "MOGATE_ADMIN_TLS_CERT", "MOGATE_ADMIN_TLS_KEY", "MOGATE_ADMIN_INSECURE_HTTP"} {
		t.Setenv(name, "")
	}
}

func TestFlags(t *testing.T) {
	clearAdminEnv(t)
	defaults, err := Parse(nil)
	if err != nil || defaults.ProxyLoopback || defaults.AdminAddr != "127.0.0.1:9443" || defaults.AdminTLS() || defaults.AdminInsecureHTTP || defaults.DataDir != "./data" || defaults.JWTSecret != "" {
		t.Fatal(defaults, err)
	}
	c, err := Parse([]string{"-proxy-loopback", "--admin-addr", "127.0.0.1:9000", "--data-dir", "my-data", "--jwt-secret", "custom"})
	if err != nil || !c.ProxyLoopback || c.AdminAddr != "127.0.0.1:9000" || c.DataDir != "my-data" || c.JWTSecret != "custom" {
		t.Fatal(c, err)
	}
}

func TestAdminBind(t *testing.T) {
	clearAdminEnv(t)
	for _, addr := range []string{"127.0.0.1:9443", "127.42.0.9:9443", "[::1]:9443", "localhost:9443", "LoCaLhOsT:9443"} {
		c, err := Parse([]string{"-admin-addr", addr})
		if err != nil || !c.AdminIsLoopback() || c.AdminTLS() || c.AdminInsecureHTTP {
			t.Errorf("expected local HTTP for %q, got %+v, %v", addr, c, err)
		}
	}
	for _, addr := range []string{":9443", "0.0.0.0:9443", "[::]:9443", "192.168.1.10:9443", "[2001:db8::1]:9443", "localhost.example:9443", "127.0.0.1", ""} {
		c, err := Parse([]string{"-admin-addr", addr})
		if c.AdminIsLoopback() || err == nil {
			t.Errorf("accepted non-loopback HTTP for %q", addr)
			continue
		}
		for _, hint := range []string{"HTTPS", "-admin-tls-self-signed", "-admin-tls-cert", "-admin-tls-key", "127.0.0.1:9443", "-admin-insecure-http", "trusted TLS reverse proxy"} {
			if !strings.Contains(err.Error(), hint) {
				t.Errorf("missing %q in %v", hint, err)
			}
		}
	}
}

func TestRemoteAdminOptions(t *testing.T) {
	clearAdminEnv(t)
	remote := []string{"-admin-addr", ":9443"}
	for _, tls := range [][]string{{"-admin-tls-self-signed"}, {"-admin-tls-cert=c", "-admin-tls-key=k"}} {
		c, err := Parse(append(remote, tls...))
		if err != nil || !c.AdminTLS() || c.AdminInsecureHTTP {
			t.Errorf("expected HTTPS with %v, got %+v, %v", tls, c, err)
		}
		if _, err := Parse(append(tls, "-admin-insecure-http")); err == nil {
			t.Errorf("accepted -admin-insecure-http with %v", tls)
		}
	}
	for _, command := range []string{"-init-only", "-reset-password-stdin", "-disable-2fa", "-configure-crowdsec", "-configure-openappsec"} {
		c, err := Parse(append(remote, command))
		if err != nil || c.Command.Name == "" || c.AdminTLS() || c.AdminInsecureHTTP {
			t.Errorf("offline command %s: %+v, %v", command, c, err)
		}
	}
	c, err := Parse(append(remote, "-admin-insecure-http"))
	if err != nil || !c.AdminInsecureHTTP || c.AdminTLS() {
		t.Fatal(c, err)
	}
	t.Setenv("MOGATE_ADMIN_INSECURE_HTTP", "true")
	c, err = Parse(remote)
	if err != nil || !c.AdminInsecureHTTP || c.AdminTLS() {
		t.Fatal(c, err)
	}
	if _, err := Parse(append(remote, "-admin-insecure-http=false")); err == nil {
		t.Fatal("explicit false did not disable remote HTTP")
	}
	if _, err := Parse(append(remote, "-admin-tls-self-signed")); err == nil {
		t.Fatal("accepted TLS with insecure HTTP from environment")
	}
	t.Setenv("MOGATE_ADMIN_INSECURE_HTTP", "oops")
	if _, err := Parse(nil); err == nil || !strings.Contains(err.Error(), "MOGATE_ADMIN_INSECURE_HTTP") {
		t.Fatal("expected malformed environment setting error", err)
	}
	if c, err := Parse([]string{"-admin-insecure-http=false"}); err != nil || c.AdminInsecureHTTP {
		t.Fatal("explicit flag should override malformed environment setting", err)
	}
}

func TestInvalidAdministrationFlags(t *testing.T) {
	clearAdminEnv(t)
	for _, args := range [][]string{
		{"-init-only", "-reset-password-stdin"},
		{"-init-only", "-configure-crowdsec"},
		{"-init-password-stdin"},
		{"-init-only=false"},
		{"-no-demo-site"},
		{"-no-demo-site", "-disable-2fa"},
		{"-cs-enable=false"},
		{"-configure-openappsec=false"},
		{"-oa-clear-token"},
		{"-configure-crowdsec", "-oa-token=secret"},
		{"-configure-openappsec", "-configure-crowdsec"},
		{"-reset-password=", "-configure-openappsec"},
		{"-reset-password-stdin", "-reset-password=secret"},
		{"-reset-password-stdin=false"},
		{"-configure-crowdsec", "-cs-api-key-stdin", "-cs-api-key=secret"},
		{"-configure-openappsec", "-oa-enable", "false"},
	} {
		if _, err := Parse(args); err == nil {
			t.Errorf("accepted incompatible flags %q", args)
		}
	}
}

func TestFleetCommands(t *testing.T) {
	clearAdminEnv(t)
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	const hub = "https://hub.example.com:9443"
	pin := strings.Repeat("aB09", 16)
	for _, tc := range []struct {
		name string
		args []string
		want AdminCommand
	}{
		{"join by flag", []string{"-fleet-join", "-fleet-hub", hub, "-fleet-token", "once",
			"-fleet-pin", pin, "-fleet-name", "Hong Kong 1", "-fleet-group", "hk"},
			AdminCommand{Name: "fleet-join", HubURL: hub, Secret: "once", CertPin: pin, NodeName: "Hong Kong 1", NodeGroup: "hk"}},
		{"join by stdin", []string{"-fleet-join", "-fleet-hub=" + hub, "-fleet-token-stdin"},
			AdminCommand{Name: "fleet-join", HubURL: hub, FromStdin: true, NodeName: hostname}},
		{"leave", []string{"-fleet-leave"}, AdminCommand{Name: "fleet-leave"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse(append([]string{"-admin-addr", ":9443"}, tc.args...))
			if err != nil || c.Command != tc.want {
				t.Fatalf("got %+v, %v, want %+v", c.Command, err, tc.want)
			}
		})
	}
}

func TestInvalidFleetFlags(t *testing.T) {
	clearAdminEnv(t)
	const hub = "-fleet-hub=https://hub.example.com:9443"
	reject := func(args ...string) {
		t.Helper()
		if _, err := Parse(args); err == nil {
			t.Errorf("accepted invalid fleet flags %q", args)
		}
	}
	reject("-fleet-join")
	reject("-fleet-join", "-fleet-token-stdin")
	reject("-fleet-join", "-fleet-hub=", "-fleet-token=once")
	reject("-fleet-join", "-fleet-hub=http://hub.example.com", "-fleet-token-stdin")
	reject("-fleet-join", "-fleet-hub=https://user:pass@hub.example.com", "-fleet-token-stdin")
	reject("-fleet-join", hub)
	reject("-fleet-join", hub, "-fleet-token=")
	reject("-fleet-join", hub, "-fleet-token-stdin=false")
	reject("-fleet-join", hub, "-fleet-token=once", "-fleet-token-stdin")
	reject("-fleet-join", hub, "-fleet-token=", "-fleet-token-stdin")
	reject("-fleet-join", hub, "-fleet-token-stdin", "-fleet-pin=ab")
	reject("-fleet-join", hub, "-fleet-token-stdin", "-fleet-pin="+strings.Repeat("z", 64))
	reject("-fleet-join=false")
	reject("-fleet-leave=false")
	for _, flag := range []string{hub, "-fleet-token=once", "-fleet-token-stdin", "-fleet-token-stdin=false",
		"-fleet-pin=", "-fleet-name=node", "-fleet-group=hk"} {
		reject(flag)
		reject("-fleet-leave", flag)
	}
	reject("-fleet-join", hub, "-fleet-token-stdin", "-fleet-leave")
	for _, other := range []string{"-init-only", "-disable-2fa", "-reset-password=pass", "-reset-password-stdin",
		"-configure-crowdsec", "-configure-openappsec"} {
		reject("-fleet-join", hub, "-fleet-token-stdin", other)
		reject("-fleet-leave", other)
	}
}

func TestAdminTLS(t *testing.T) {
	clearAdminEnv(t)
	t.Setenv("MOGATE_ADMIN_TLS_SELF_SIGNED", "true")
	c, err := Parse(nil)
	if err != nil || !c.AdminTLSSelfSigned || !c.AdminTLS() {
		t.Fatal(c, err)
	}
	c, err = Parse([]string{"-admin-tls-self-signed=false"})
	if err != nil || c.AdminTLS() {
		t.Fatal(c, err)
	}
	t.Setenv("MOGATE_ADMIN_TLS_SELF_SIGNED", "oops")
	if _, err := Parse(nil); err == nil {
		t.Fatal("accepted malformed TLS setting")
	}
	t.Setenv("MOGATE_ADMIN_TLS_SELF_SIGNED", "0")
	for _, args := range [][]string{{"-admin-tls-key=k"}, {"-admin-tls-cert=c"}, {"-admin-tls-cert=c", "-admin-tls-key=k", "-admin-tls-self-signed"}} {
		if _, err := Parse(args); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
	t.Setenv("MOGATE_ADMIN_TLS_CERT", "c")
	t.Setenv("MOGATE_ADMIN_TLS_KEY", "k")
	c, err = Parse([]string{"-admin-tls-key=k2"})
	if err != nil || !c.AdminTLS() || c.AdminTLSCert != "c" || c.AdminTLSKey != "k2" {
		t.Fatal(c, err)
	}
}

func TestNginxConfig(t *testing.T) {
	clearAdminEnv(t)
	cfg, err := Parse([]string{"-import-nginx"})
	if err != nil || cfg.Command != (AdminCommand{Name: "import-nginx", NginxMode: "observe"}) {
		t.Fatal(cfg.Command, err)
	}
	cfg, err = Parse([]string{"-import-nginx", "-nginx-path", "a,b", "-nginx-mode", "protect", "-nginx-enable", "-nginx-certs", "-nginx-dry-run", "-nginx-node", "east"})
	if err != nil || cfg.Command != (AdminCommand{Name: "import-nginx", NginxPath: "a,b", NginxMode: "protect", NginxEnable: true, NginxCerts: true, NginxDryRun: true, NginxNode: "east"}) {
		t.Fatal(cfg.Command, err)
	}
	for _, args := range [][]string{
		{"-nginx-verbose"}, {"-nginx-dry-run"}, {"-nginx-mode", "observe"}, {"-import-nginx=false"},
		{"-import-nginx", "-nginx-mode", "bypass"}, {"-import-nginx", "-nginx-mode="},
		{"-import-nginx", "-fleet-leave"}, {"-import-nginx", "-configure-openappsec"}, {"-import-nginx", "-init-only"},
	} {
		if _, err := Parse(args); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}
