package nginximport

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io/fs"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseHTTP(t *testing.T) {
	plan, err := ParseConfig(`# ignored
 include /etc/nginx/*.conf;
 stream {server {listen 3306;}}
 http {
 server {listen [::]:80 default_server;server_name App.test;return 308 https://$host$request_uri;}
 server {server_name app.test;rewrite ^ https://app.test permanent;}
 server {listen 80;listen 443 ssl http2;listen 443 quic;
 server_name "" _ "app.test" '*.example.test' ~^bad;
 ssl_certificate /no.pem;ssl_certificate_key /no.key;
 location /api { proxy_pass http://different; }
 location = / {proxy_pass "https://pool/base$request_uri";sub_filter 'a#;}' "b\"c"; }
 if ($scheme = http) {return 301 https://$host$request_uri;}
 }
 upstream pool {server one:80 weight=4;server two:90 weight=bad;server gone down;server unix:/tmp/x;server spare backup;}
 }`, ParseOptions{IncludeCerts: true, NodeID: "edge"})
	if err != nil || len(plan.Candidates) != 3 || len(plan.Warnings) != 1 || len(plan.ScannedFiles) != 0 {
		t.Fatal(plan, err)
	}
	// The plain servers redirect one name only. The HTTPS block also
	// covers a wildcard and has its own 301. Keep all three meanings.
	first, second := plan.Candidates[0], plan.Candidates[1]
	if len(first.Site.Routes) != 1 || first.Site.Routes[0].Redirect == nil || first.Site.Routes[0].Redirect.Code != 308 ||
		second.Site.Web == nil || len(second.Site.Web.Rewrites) != 1 || second.Site.Web.Rewrites[0].Replacement != "https://app.test" {
		t.Fatal("discarded a distinct redirect")
	}
	c := plan.Candidates[2]
	s := c.Site
	// sub_filter needs review, but the candidate and its backup origin are retained.
	if !c.RedirectMerged || c.Recommended || !c.Supported || s.Web == nil || s.Web.RedirectPort != 80 || s.Web.RedirectCode != 301 || c.CertImported || !s.ForceHTTPS || !s.TLSEnabled || !s.HTTP3Enabled || !s.AutoTLS || s.ListenPort != 443 || s.Enabled || s.Mode != "observe" || s.NodeID != "edge" || len(s.Domains) != 2 || s.Name != "app.test" {
		t.Fatal(c)
	}
	if len(s.Upstreams) != 0 || len(s.Routes) != 2 || s.Routes[0].Path != "/api" || s.Routes[1].Path != "/" || !s.Routes[1].Exact || s.Routes[1].StripPrefix {
		t.Fatal(s.Routes)
	}
	if nodes := s.Routes[1].Upstreams; len(nodes) != 3 || !nodes[2].Backup || nodes[2].URL != "https://spare/base" || nodes[0].URL != "https://one:80/base" || nodes[0].Weight != 4 || nodes[1].Weight != 1 {
		t.Fatal(nodes)
	}
	for _, text := range []string{"backup", "unix:", "ACME", "sub_filter", "正则"} {
		if !strings.Contains(strings.Join(c.Warnings, " "), text) {
			t.Fatal(c.Warnings)
		}
	}
}

func TestUnsupportedAndSyntax(t *testing.T) {
	for body, warning := range map[string]string{
		"server_name ~^bad;proxy_pass http://abc;":             "缺少有效",
		"server_name a;location / { fastcgi_pass x; }":         "FastCGI",
		"server_name a;root /;":                                "根目录",
		"server_name a;proxy_pass http://${host}$request_uri;": "动态",
		"server_name a;return 200 ok;":                         "return",
	} {
		p, err := ParseConfig("server {"+body+"}", ParseOptions{})
		if err != nil || len(p.Candidates) != 1 || p.Candidates[0].Recommended || p.Candidates[0].Supported || !strings.Contains(strings.Join(p.Candidates[0].Warnings, " "), warning) {
			t.Fatal(body, p, err)
		}
	}
	// Catch-all server_name _ maps to MoGate's wildcard domain "*".
	catchAll, err := ParseConfig("server { listen 80; server_name _; proxy_pass http://127.0.0.1:18091/; }", ParseOptions{})
	if err != nil || len(catchAll.Candidates) != 1 || !catchAll.Candidates[0].Supported || !catchAll.Candidates[0].Recommended || len(catchAll.Candidates[0].Site.Domains) != 1 || catchAll.Candidates[0].Site.Domains[0] != "*" {
		t.Fatal(catchAll, err)
	}
	// Empty wildcard include glob stays quiet; permission error gives Chinese guidance.
	permPlan, err := ParseConfig("include /nonexistent/empty/*; include /etc/nginx/private/secret.conf;", ParseOptions{
		ReadFile: func(path string) ([]byte, error) {
			return nil, fmt.Errorf("stat %s: %w", path, fs.ErrPermission)
		},
	})
	if err != nil || len(permPlan.Warnings) != 1 || !strings.Contains(permPlan.Warnings[0], "无权读取") || !strings.Contains(permPlan.Warnings[0], "sudo mogate-ctl import-nginx") {
		t.Fatal(permPlan, err)
	}
	for _, bad := range []string{"}", "server {", "server {root x}", "server_name 'a;", "x \\", strings.Repeat("if {", 150)} {
		if _, err := ParseConfig(bad, ParseOptions{}); err == nil {
			t.Fatal(bad)
		}
	}
}

func TestLocalDiscovery(t *testing.T) {
	dir := t.TempDir()
	put := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	main := put("nginx.conf", "http { include site*; }")
	put("site", "include nginx.conf;server {listen 0.0.0.0:8080; server_name local.test; proxy_pass http://localhost:90${request_uri};}")
	put(".hidden", "server {}")
	p, err := ParseLocalNginx([]string{main, dir, filepath.Join(dir, "*.conf")}, ParseOptions{DefaultMode: "protect", DefaultEnabled: true})
	if err != nil || len(p.ScannedFiles) != 2 || len(p.Candidates) != 1 || !strings.Contains(strings.Join(p.Warnings, " "), "循环") {
		t.Fatal(p, err)
	}
	s := p.Candidates[0].Site
	if s.ListenPort != 8080 || s.Mode != "protect" || s.Enabled || !strings.Contains(strings.Join(s.ImportReview, " "), "include") || s.Upstream != "http://localhost:90" {
		t.Fatal(s)
	}
}

func TestLocalIncludeNullDevice(t *testing.T) {
	if os.DevNull != "/dev/null" {
		t.Skip("requires Unix device files")
	}
	for _, tc := range []struct {
		target string
		wantOK bool
	}{
		{os.DevNull, true},
		{"/dev/zero", false},
		{"missing", false},
		{".", false},
	} {
		t.Run(tc.target, func(t *testing.T) {
			dir := t.TempDir()
			enabled := filepath.Join(dir, "sites-enabled")
			if err := os.Mkdir(enabled, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(tc.target, filepath.Join(enabled, "default")); err != nil {
				t.Fatal(err)
			}
			main := filepath.Join(dir, "nginx.conf")
			if err := os.WriteFile(main, []byte("http { include sites-enabled/*; }"), 0600); err != nil {
				t.Fatal(err)
			}
			site := "server { listen 80; server_name local.test; location / { proxy_pass http://127.0.0.1:9000; } }"
			if err := os.WriteFile(filepath.Join(enabled, "site.conf"), []byte(site), 0600); err != nil {
				t.Fatal(err)
			}
			plan, err := ParseLocalNginx([]string{main}, ParseOptions{DefaultEnabled: true})
			if err != nil || len(plan.Candidates) != 1 {
				t.Fatal(plan, err)
			}
			c := plan.Candidates[0]
			if c.Recommended != tc.wantOK || c.Site.Enabled != tc.wantOK ||
				(len(c.Site.ImportReview) == 0) != tc.wantOK || (len(plan.Warnings) == 0) != tc.wantOK {
				t.Fatalf("recommended=%t enabled=%t review=%v warnings=%v", c.Recommended, c.Site.Enabled, c.Site.ImportReview, plan.Warnings)
			}
		})
	}
}

func TestIncludeLimits(t *testing.T) {
	var paths []string
	for i := range 260 {
		paths = append(paths, fmt.Sprintf("f%d", i))
	}
	read := func(path string) ([]byte, error) {
		var n int
		fmt.Sscanf(path, "f%d", &n)
		return fmt.Appendf(nil, "include f%d;", n+1), nil
	}
	p, err := ParseLocalNginx(paths[:1], ParseOptions{ReadFile: read})
	if err != nil || len(p.ScannedFiles) != 9 || len(p.Warnings) == 0 {
		t.Fatal(p, err)
	}
	p, err = ParseLocalNginx(paths, ParseOptions{ReadFile: func(string) ([]byte, error) { return nil, nil }})
	if err != nil || len(p.ScannedFiles) != 256 || len(p.Warnings) == 0 {
		t.Fatal(p, err)
	}
}

func TestCertificate(t *testing.T) {
	ts := httptest.NewTLSServer(nil)
	defer ts.Close()
	pair := ts.TLS.Certificates[0]
	der, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"/base/c": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}),
		"/base/k": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
	}
	for _, valid := range []bool{true, false} {
		if !valid {
			files["/base/k"] = nil
		}
		p, err := ParseConfig("server {listen 443;server_name x;ssl_certificate c;ssl_certificate_key k;proxy_pass http://y;}", ParseOptions{IncludeCerts: true, BaseDir: "/base", ReadFile: func(path string) ([]byte, error) { return files[path], nil }})
		if err != nil {
			t.Fatal(err)
		}
		c := p.Candidates[0]
		if c.CertImported != valid || c.Site.AutoTLS == valid || (c.Site.KeyPEM != "") != valid {
			t.Fatal("unexpected certificate mode")
		}
	}
}
