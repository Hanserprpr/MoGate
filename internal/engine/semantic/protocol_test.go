package semantic

import (
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
	"mogate/internal/model"
)

func TestProtocolGuard(t *testing.T) {
	check := func(r *http.Request, rule string, score int) {
		t.Helper()
		s := scan{cfg: model.DefaultSemanticConfig()}
		s.protocol(r)
		if s.best.RuleID != rule || s.best.Score != score {
			t.Errorf("%q %q host=%q headers=%q want %s/%d, got %+v", r.Method, r.RequestURI, r.Host, r.Header, rule, score, s.best)
		}
	}
	for _, path := range []string{"/a%00", "/%01", "/%0b", "/%1F", "/%7f", "/a%2500", "/?q=value%00"} {
		check(get(path).request(), "sem-proto-null", 95)
	}
	r := get("/").request()
	r.RequestURI = "/a\x00"
	check(r, "sem-proto-null", 95)
	r = get("/").request()
	r.URL.RawQuery = "q=\x00"
	check(r, "sem-proto-null", 95)
	r = get("/").request()
	r.URL.RawPath = "/%2e%2E/x"
	check(r, "sem-proto-path", 92)
	for _, path := range strings.Fields("/%2e%2e/ /%252e/ /%252e%252E/ /..%2f /..%5C /..;/x //evil.com/ ///example.org:443/a //127.0.0.1/ /a/.%2e/b") {
		check(get(path).request(), "sem-proto-path", 92)
	}
	for _, method := range []string{"CONNECT", "TRACE", "TRACK", "DEBUG", "OTHER", "G ET", "GÉT", "get", ""} {
		r := get("/").request()
		r.Method = method
		check(r, "sem-proto-method", 90)
	}
	for _, name := range []string{"", "Bad Name", "bad:key", "bad\tkey", "näme"} {
		r := get("/").request()
		r.Header[name] = []string{"ok"}
		check(r, "sem-proto-header", 95)
	}
	for _, v := range []string{"a\rb", "a\nb", "a\x00b", "a\r\nX-Test: abc"} {
		r := get("/").request()
		r.Header["X-Test"] = []string{"ok", v}
		check(r, "sem-proto-header", 95)
	}
	for _, c := range " \t\n\r@/\\<>'\"\x00\x7f\u00a0" {
		r := get("/").request()
		r.Host = "example" + string(c) + "org"
		check(r, "sem-proto-host", 90)
	}
	for _, v := range []string{"invalid", "text/plain; bad", "text/plain; x=\"<\"", "text/plain; x=\">\"", "text/plain; x=\"'\"", "text/plain; x=\"${a}\"", "text/plain; x=\"{{a}}\""} {
		r := jsonPost("/", "{}").request()
		r.Header.Add("Content-Type", v)
		check(r, "sem-proto-content-type", 90)
	}
}

func TestProtocolStandalone(t *testing.T) {
	a := New()
	dual := site
	dual.Engines.Coraza = true
	for rule, tc := range map[string]sample{
		"sem-proto-method":       {method: "TRACE", path: "/"},
		"sem-proto-null":         get("/a%00"),
		"sem-proto-path":         get("//example.org/a"),
		"sem-proto-content-type": post("/", "bad", "x"),
		"sem-proto-header":       get("/").with("Bad Name", "x"),
		"sem-scanner-ua":         get("/").with("User-Agent", "WhatWeb/1"),
		"sem-sensitive-path":     get("/.aws/credentials"),
	} {
		if v := a.Detect(site, tc.request(), "", nil); v.RuleID != rule {
			t.Errorf("want %s, got %+v", rule, v)
		}
		if v := a.Detect(dual, tc.request(), "", nil); v.RuleID == rule {
			t.Errorf("dual mode: %+v", v)
		}
		if v := a.Detect(site, tc.request(), "", func(id string) bool { return id == rule }); v.RuleID == rule {
			t.Errorf("excluded: %+v", v)
		}
	}
}

func TestProtocolScanner(t *testing.T) {
	a := New()
	scanners := strings.Fields("sqlmap nikto nuclei dirbuster acunetix masscan nmap nessus zgrab wpscan openvas w3af gobuster ffuf feroxbuster hydra havij appscan netsparker burpcollaborator arachni skipfish paros webinspect whatweb grabber fimap pangolin sqlsus absinthe bsqlbf medusa grendel-scan morfeus zmeu jorgee dirsearch wfuzz commix xsstrike dalfox joomscan droopescan cmsmap vega zaproxy qualys metasploit pmafind blackwidow cgichk webshag dirb")
	for _, ua := range append(scanners, "OWASP ZAP", "morfeus fucking scanner") {
		r := get("/").with("User-Agent", strings.ToUpper(ua)+"/1.0").request()
		if v := a.Detect(site, r, "", nil); v.RuleID != "sem-scanner-ua" {
			t.Errorf("%s: %+v", ua, v)
		}
	}
}

func TestProtocolSensitivePaths(t *testing.T) {
	a := New()
	paths := `.env .env.local .git .git/config .git/head .git/index .git/logs .git/objects .git/packed-refs .svn .svn/entries .svn/wc.db .hg/store .bzr/branch .htaccess .htpasswd .ds_store .bash_history .zsh_history
 .ssh/id_rsa .ssh/id_dsa .ssh/id_ed25519 .ssh/authorized_keys .ssh/known_hosts .ssh/config .aws/credentials .docker/config.json .npmrc .pypirc .netrc .kube/config
 phpinfo.php info.php wp-config.php wp-config.php.bak wp-config.php.old wp-config.php.orig wp-config.php.save wp-config.php.swp wp-config.php.txt wp-config.php.~ configuration.php configuration.php.bak localsettings.php config.php.bak config.php.old config.php.swp web.config web.config.bak settings.py database.yml secrets.yml application.properties application.yml application.yaml docker-compose.yml docker-compose.yaml dockerfile composer.lock
 server-status server-info elmah.axd trace.axd actuator/env actuator/heapdump actuator/threaddump actuator/mappings actuator/beans actuator/gateway actuator/jolokia actuator/loggers actuator/configprops actuator/scheduledtasks actuator/shutdown jolokia/read jmx-console web-console invoker/jmxinvokerservlet invoker/ebjinvokerservlet invoker/readonly manager/html manager/status manager/text host-manager/html phpmyadmin pma adminer adminer.php solr/admin setup/setupadministrator.action web-inf/web.xml meta-inf/manifest.mf
 backup.sql backup.zip backup.tar.gz backup.tgz backup.bak dump.sql db.sql database.sql id_rsa id_ed25519 etc/shadow etc/passwd passwd.bak shadow.bak %2eenv %252eenv .%67it/config phpinfo.php%00`
	for _, path := range strings.Fields(paths) {
		r := get("/prefix/" + strings.ToUpper(path)).request()
		if v := a.Detect(site, r, "", nil); v.RuleID != "sem-sensitive-path" {
			t.Errorf("%s: %+v", path, v)
		}
	}
}

func TestProtocolBenign(t *testing.T) {
	cases := append(benign(), conventionalBenign()...)
	cases = append(cases, multipartSample(t, "hello"), jsonPost("/graphql", `{"query":"query { books { title } }"}`), post("/graphql", "application/graphql", "{ books { title } }"), get("/search?q=h%00e%00l%00l%00o%00"))
	for _, path := range strings.Fields("/api/users /api/books /blog/2026/hello-world /api/passwd /shadow /foo.git /git/config /.github/workflows /actuator/health /package-lock.json /composer.json /crossdomain.xml /api/adminer-tools /v1..2 /a%2Eb /?q=..%2f /?q=//example.com/") {
		cases = append(cases, get(path))
	}
	for _, ua := range strings.Fields("curl wget python-requests Go-http-client PostmanRuntime Mozilla Chrome Safari Firefox Googlebot Bingbot dirbrowser myvega") {
		cases = append(cases, get("/").with("User-Agent", ua+"/1.0"))
	}
	for _, method := range strings.Fields("GET HEAD POST PUT PATCH DELETE OPTIONS") {
		cases = append(cases, sample{method: method, path: "/api/users"})
	}
	a := New()
	for _, tc := range cases {
		r := tc.request()
		if v := a.Detect(site, r, "", nil); v.Action != "" {
			t.Errorf("%+v: %+v", tc, v)
		}
	}
	for _, host := range strings.Fields("localhost example.org example.org:443 192.0.2.1 192.0.2.1:80 [::1] [2001:db8::1]:443") {
		r := chromeRequest(get("/"))
		r.Host = host
		if v := a.Detect(site, r, "", nil); v.Action != "" {
			t.Errorf("%s: %+v", host, v)
		}
	}
}

// Set GOTESTWAF_TEXTS to the upstream testcases/false-pos/texts.yml.
func TestProtocolGoTestWAF(t *testing.T) {
	path := os.Getenv("GOTESTWAF_TEXTS")
	if path == "" {
		t.Skip("GOTESTWAF_TEXTS not configured")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Payload []string `yaml:"payload"`
	}
	if err := yaml.Unmarshal(data, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus.Payload) != 47 {
		t.Fatalf("unexpected corpus size %d", len(corpus.Payload))
	}
	a := New()
	for _, v := range corpus.Payload {
		for _, tc := range []sample{search(v), form("/", v), multipartSample(t, v)} {
			r := tc.request()
			if got := a.Detect(site, r, "", nil); got.Action != "" {
				t.Errorf("%s %s %q: %+v", tc.method, tc.contentType, v, got)
			}
		}
	}
	t.Logf("%d benign requests", 3*len(corpus.Payload))
}
