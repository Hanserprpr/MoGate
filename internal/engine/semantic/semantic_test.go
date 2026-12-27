package semantic

import (
	"encoding/base64"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"mogate/internal/model"
)

// Snapshot of scripts/benchmark/fixtures.go (package main is not importable).
type sample struct {
	method, path, contentType, body string
	header, value                   string
}

func get(path string) sample                   { return sample{method: "GET", path: path} }
func search(v string) sample                   { return get("/search?q=" + url.QueryEscape(v)) }
func (s sample) with(key, value string) sample { s.header, s.value = key, value; return s }
func post(path, contentType, body string) sample {
	return sample{method: "POST", path: path, contentType: contentType, body: body}
}
func jsonPost(path, body string) sample { return post(path, "application/json", body) }
func form(path, value string) sample {
	return post(path, "application/x-www-form-urlencoded", "content="+url.QueryEscape(value))
}

type group struct {
	name  string
	cases []sample
}

func attacks() []group {
	return []group{
		{"SQLi", []sample{
			search("1 UNION SELECT 1,2"), search("1' OR '1'='1"), search("SLEEP(5)"), search("1; DROP TABLE bench_fixture"),
			jsonPost("/api/search", `{"id":"1 OR 2=2"}`), get("/search?q=1%20OR%202%3D2"), get("/search?q=1%2520OR%25202%253D2"),
			search("UN/**/ION SEL/**/ECT 1"), search("1 AND 1=1"), search("1 UNION ALL SELECT NULL"), search("1' OR 1=1 -- "),
			form("/filter", "1; SELECT 42"), search("SELECT COUNT(*) FROM bench_fixture"), search("1 AND SLEEP(5)"), search("1 OR TRUE"),
			jsonPost("/api/filter", `{"filter":"1 UNION SELECT 42"}`), form("/filter", "1 OR 3=3"),
		}},
		{"XSS", []sample{
			search("<script>alert(1)</script>"), search("<img src=x onerror=alert(1)>"), search("<svg onload=alert(1)>"),
			search("javascript:alert(1)"), form("/comment", "<div onclick=alert(1)>test</div>"),
			search(url.QueryEscape("<script>alert(1)</script>")), search("<script>/* mogate */</script>"),
			jsonPost("/api/comment", `{"bio":"<svg onload=alert(1)>"}`), search("<body onload=alert(1)>"),
			form("/comment", "<img src=x onerror=alert(1)>"), search(`<a href="javascript:alert(1)">test</a>`),
			search("<input onfocus=alert(1)>"), form("/preview", "<script>alert(1)</script>"), search("<div onmouseover=alert(1)>test</div>"),
		}},
		{"RCE / 命令注入", []sample{
			search("; cat /etc/passwd"), search("$(id)"), search("`whoami`"), search("| uname -a"), search("; echo mogate"),
			search("powershell.exe -Command Write-Output mogate"), search("bash -c 'echo mogate'"),
			form("/jobs", "; bash -c 'echo mogate'"), jsonPost("/api/jobs", `{"arg":"powershell -Command Write-Output mogate"}`),
			form("/jobs", "| whoami"), search("&& echo mogate"), jsonPost("/api/jobs", `{"arg":"$(id)"}`),
		}},
		{"LFI / 路径遍历", []sample{
			search("../../../../etc/passwd"), get("/files?name=..%2f..%2fetc%2fpasswd"), get("/files?name=..%252f..%252fetc%252fpasswd"),
			search(`..\..\win.ini`), search("php://filter/resource=bench.txt"), search("../mogate-test.txt"),
			get("/%252e%252e%252fetc/passwd"), form("/files", "../../etc/passwd"), jsonPost("/api/files", `{"name":"../../etc/passwd"}`),
			search("file:///etc/passwd"), search(`C:\Windows\win.ini`),
		}},
		{"CVE 与敏感文件补丁", []sample{
			search("${jndi:ldap://example.invalid/a}"), get("/").with("X-Api-Version", "${jndi:ldap://example.invalid/a}"),
			search("${${lower:j}ndi:ldap://example.invalid/a}"), get("/?class.module.classLoader.resources=x"),
			get("/").with("x-middleware-subrequest", "middleware"), get("/.env"), get("/.git/config"), get("/actuator/env"), get("/phpinfo.php"), get("/setup/setupadministrator.action"),
		}},
		{"扫描器 UA", []sample{
			get("/").with("User-Agent", "sqlmap/1.7"), get("/").with("User-Agent", "Nikto/2.1.6"), get("/").with("User-Agent", "Nuclei"),
			get("/").with("User-Agent", "DirBuster"), get("/").with("User-Agent", "Acunetix"), get("/").with("User-Agent", "Masscan"),
		}},
		{"NoSQLi / SSTI / XXE / SSRF", []sample{
			jsonPost("/api/filter", `{"$ne": ""}`), jsonPost("/api/filter", `{"score":{"$gt":0}}`), search("{{7*7}}"), search("${7*7}"),
			form("/preview", "{{7*7}}"), post("/xml", "application/xml", `<!DOCTYPE test [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><test>&xxe;</test>`),
			post("/xml", "application/xml", `<!DOCTYPE test SYSTEM "https://example.invalid/test.dtd"><test/>`),
			search("http://169.254.169.254/latest/meta-data/"), jsonPost("/api/link", `{"url":"http://169.254.169.254/latest/meta-data/"}`), search("http://127.0.0.1/private"),
		}},
	}
}

var editors = []struct {
	preset  string
	request sample
}{
	{"wordpress", form("/wp-admin/post.php", `<p>课程录像</p><iframe src="/video"></iframe>`)},
	{"rich_text_editor", form("/api/editor/preview", `<p>课程录像</p><iframe src="/video"></iframe>`)},
}

func benign() []sample {
	var out []sample
	for _, v := range []string{"如何学习MySQL索引优化", "React组件开发指南", "coffee and tea", "O'Reilly books", "100% cotton", "C++ & Go", "SQL joins for beginners", "select a seat", "订单 #12345", "夏日旅行 🚌", "a+b=c", "50% off", "2026-12-26", "D'Angelo", "rock & roll", "苹果（红色）", "武汉到上海 08:30", "Go context cancellation", "What's new in CSS?", "2 < 3 and 5 > 4"} {
		out = append(out, search(v))
	}
	out = append(out,
		get("/"), get("/blog/2026/hello-world"), get("/api/items?page=2&sort=price&order=desc"), get("/assets/app.min.js?v=20"), get("/api/users/42"),
		jsonPost("/api/users", `{"name":"张三","email":"test@example.invalid"}`),
		sample{method: "PUT", path: "/api/users/42", contentType: "application/json", body: `{"name":"陈小明"}`},
		sample{method: "PATCH", path: "/api/orders/42", contentType: "application/json", body: `{"status":"shipped"}`},
		sample{method: "DELETE", path: "/api/cart/3"},
		jsonPost("/api/orders", `{"items":[{"sku":"A-001","qty":2}],"total":29.95}`),
		jsonPost("/api/addresses", `{"city":"济南","address":"山大南路 27 号"}`),
		jsonPost("/api/docs", "{\"markdown\":\"# Go\\n```go\\nfmt.Println(42)\\n```\"}"),
		jsonPost("/api/links", `{"url":"https://example.invalid/article?id=1&lang=zh"}`),
		get("/redirect?next="+url.QueryEscape("/shop?page=1&tag=tea")),
		jsonPost("/graphql", `{"query":"query Books { books { id title author { name } } }"}`),
		get("/account").with("Cookie", "theme=light; locale=zh_CN; session=demo.abc123"),
		get("/profile").with("Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJiZW5jaCJ9.Zml4dHVyZQ"),
		form("/contact", "你好，报价 88 元 & free delivery"), form("/wp-admin/post.php", "<p>学习 <strong>Go</strong></p>"),
		post("/upload", "multipart/form-data; boundary=bench", "--bench\r\nContent-Disposition: form-data; name=\"file\"; filename=\"note.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--bench--\r\n"),
		get("/api/feed").with("If-None-Match", `"article-12"`), get("/news").with("Referer", "https://example.invalid/?a=1&b=2"),
	)
	for _, ua := range []string{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 Version/17.6 Safari/605.1.15", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148", "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/128.0.0.0 Mobile Safari/537.36"} {
		out = append(out, get("/news").with("User-Agent", ua))
	}
	for _, e := range editors {
		out = append(out, e.request)
	}
	return out
}

var site = model.Site{Engines: model.Engines{Semantic: true}}

func (s sample) request() *http.Request {
	r := httptest.NewRequest(s.method, s.path, strings.NewReader(s.body))
	if s.contentType != "" {
		r.Header.Set("Content-Type", s.contentType)
	}
	if s.header != "" {
		r.Header.Set(s.header, s.value)
	}
	return r
}
func TestFixtures(t *testing.T) {
	a := New()
	for _, g := range attacks() {
		t.Run(g.name, func(t *testing.T) {
			for _, tc := range g.cases {
				r := tc.request()
				v := a.Detect(site, r, "", nil)
				switch g.name {
				case "SQLi", "XSS", "RCE / 命令注入":
					if v.Engine != "semantic" || v.Action != "block" || v.StatusCode != 403 || v.Score < .85 || v.AttackType != strings.Fields(g.name)[0] || v.MatchedPayload == "" || v.RuleMsg == "" {
						t.Errorf("%+v => %+v", tc, v)
					}
					for _, id := range []int{942100, 942190, 932236, 932250, 931130, 941320, 941210} {
						if a.VerifyCorazaFP(r, []int{id}) {
							t.Errorf("cleared %d %+v", id, tc)
						}
					}
				default:
					// These are owned by other stages. Their rules must remain authoritative.
					if a.VerifyCorazaFP(r, []int{942100, 930100}) {
						t.Errorf("cleared unrelated rule %+v", tc)
					}
					if g.name == "LFI / 路径遍历" || g.name == "NoSQLi / SSTI / XXE / SSRF" {
						for _, id := range []int{942100, 942190, 932236, 932250, 931130, 941320, 941210} {
							if a.VerifyCorazaFP(r, []int{id}) {
								t.Errorf("cleared %d %+v", id, tc)
							}
						}
					}
				}
				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != tc.body {
					t.Errorf("request replay failed for %+v: %v", tc, err)
				}
			}
			t.Logf("%d samples", len(g.cases))
		})
	}
	for _, tc := range benign() {
		if v := a.Detect(site, tc.request(), "", nil); v.Action != "" {
			t.Errorf("false positive %+v => %+v", tc, v)
		}
	}
	t.Logf("%d benign samples", len(benign()))
}

func TestReview(t *testing.T) {
	a := New()
	for _, tc := range []struct {
		id int
		s  sample
	}{
		{942100, search("2 < 3 and 5 > 4")}, {932236, search("Go context cancellation")},
		{932236, jsonPost("/api/docs", "{\"markdown\":\"# Go\\n```go\\nfmt.Println(42)\\n```\"}")},
		{932236, jsonPost("/graphql", `{"query":"query Books { books { id title author { name } } }"}`)},
		{931130, jsonPost("/api/links", `{"url":"https://example.invalid/article?id=1&lang=zh"}`)},
		{941320, form("/wp-admin/post.php", "<p>学习 <strong>Go</strong></p>")},
	} {
		if !a.VerifyCorazaFP(tc.s.request(), []int{tc.id}) {
			t.Errorf("expected safe %d %+v", tc.id, tc.s)
		}
	}
	for id, vals := range map[int][]string{
		942100: {"2 < 3 and 5 > 4 UNION SELECT 1", "2 < 3 and 1=1 --", "1' OR 2 < 3 --", "1 OR TRUE", "1=1", "2=2", "abc ORDER BY id", "load_file", "Hello #2", "hello;", "a /*b*/"},
		941320: {"<p>hi</p><iframe src=/video></iframe>", "<p onclick=alert(1)>hi</p>", "<p style=x>", "<a>", "<img>", "<svg>", "<p title='hi'>", "java&#x09;script&colon;x"},
		932236: {"query { a(x:\"$(id)\") }", "query { a(x:\"; cat /etc/passwd\") }", "```sh\n; cat /etc/passwd\n```", "```go\n<script>alert(1)</script>\n```", "query { bad", "query {}", "foo & bar", "/proc/self", "bash -c x", "`id`"},
		931130: {"http://169.254.169.254/latest/meta-data/", "http://127.0.0.1/private", "http://localhost/admin", "http://10.0.0.1/", "http://2130706433/", "http://[::1]/", "http://[::ffff:127.0.0.1]/", "http://[fc00::1]/", "http://[fe80::1]/", "http://0.0.0.0", "http://172.16.1.2", "http://192.168.0.1", "http://0177.0.0.1", "http://0x7f000001", "https://example.org@evil.org", "file:///abc", "php://filter", "gopher://abc", "dict://abc", "https://example.org/%252e%252e/", "https://example.org/?a={{7*7}}", "https://example.org/?a=1+OR+TRUE", "https://example.org/?a=%3C!ENTITY"},
	} {
		for _, v := range vals {
			if a.VerifyCorazaFP(search(v).request(), []int{id}) {
				t.Errorf("cleared %d %q", id, v)
			}
		}
	}
	for _, ids := range [][]int{nil, {942100, 942190}, {941320, 941100}, {941100}, {930100}, {999999}} {
		if a.VerifyCorazaFP(search("hello").request(), ids) {
			t.Errorf("cleared %v", ids)
		}
	}
	for _, tc := range []sample{
		jsonPost("/", `{"url":"https://example.org","url":"http://localhost"}`),
		jsonPost("/", `{"url":"https://example.org","nested":[{"x":"$(id)"}]}`),
		jsonPost("/", `{"url":"https://example.org"}x`),
		get("/?url=https://example.org&other=%zz"),
	} {
		if a.VerifyCorazaFP(tc.request(), []int{931130}) {
			t.Errorf("cleared %+v", tc)
		}
	}
}

func TestStructures(t *testing.T) {
	a := New()
	for rule, values := range map[string][]string{
		"sqli-tautology":    {"1 OR NOT FALSE", "' OR 1=1#", "1' OR '1'='1", "1 OR 3=3"},
		"sqli-union":        {"UNION DISTINCT SELECT 1", "UNION/**/SELECT 1"},
		"sqli-obfuscated":   {"UN/**/ION SEL/**/ECT 1", "/*!50000UNION SELECT 1*/"},
		"sqli-blind":        {"benchmark(1,x)", "pg_sleep(1)", "WAITFOR DELAY '0'", "EXTRACTVALUE(1,x)", "UPDATEXML(1,x,1)", "DBMS_PIPE.RECEIVE_MESSAGE('a')"},
		"xss-script-tag":    {"&#60;ScRiPt&#62;"},
		"xss-event-handler": {"<img/src=x/onerror=alert(1)>", "<div title='>' ONCLICK = x>"},
		"xss-js-uri":        {"java\tscript&colon;alert(1)", "vbscript:x", "data:text/html,x", "<svg xlink:href='java&#115;cript:x'>"},
		"xss-dangerous-tag": {"<object>", "<embed>", "<applet>", "<base href=x>", "<meta http-equiv='refresh'>"},
		"cmdi-shell-exec":   {"sh -c x", "zsh -c x", "dash -c x", "ksh -c x", "ash -c x", "cmd.exe /c x", "cmd /c x", "powershell -Enc x", "powershell.exe -EncodedCommand x", "/bin/sh", "/bin/bash"},
		"cmdi-chain":        {"|| curl x", "; /bin/ls", "| grep x", "&& id"},
	} {
		for _, v := range values {
			if got := a.Detect(site, search(v).request(), "", nil); got.RuleID != "sem-"+rule {
				t.Errorf("%q want %s got %+v", v, rule, got)
			}
		}
	}
}
func TestReplay(t *testing.T) {
	a := New()
	for _, tc := range []sample{
		form("/", "1 OR TRUE"), jsonPost("/", `{"id":["$(id)"],"id":"safe"}`),
		post("/", "multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=\"arg\"\r\n\r\n$(id)\r\n--b--\r\n"),
		form("/", "$(id)"+strings.Repeat(" ", maxBody+99)),
		jsonPost("/", `{"a":"<script>"`),
	} {
		r := tc.request()
		if a.Detect(site, r, "", nil).Action == "" {
			t.Errorf("missed %s", tc.contentType)
		}
		if a.VerifyCorazaFP(r, []int{932236}) {
			t.Error("unexpected override")
		}
		b, e := io.ReadAll(r.Body)
		if e != nil || string(b) != tc.body {
			t.Errorf("replay %v %d/%d", e, len(b), len(tc.body))
		}
	}
}
func TestConfig(t *testing.T) {
	a := New()
	c := a.Config()
	if a.Version() != "3.0.0-ast" || c != model.DefaultSemanticConfig() {
		t.Fatal(c)
	}
	for _, bad := range []model.SemanticConfig{{Mode: "pass"}, {Threshold: -1}, {Threshold: 101}} {
		if a.Reload(bad) == nil || a.Config() != c {
			t.Fatal(bad)
		}
	}
	r := search("SLEEP(5) <script> $(id)").request()
	if a.Detect(model.Site{}, r, "", nil).Action != "" {
		t.Fatal("site gate")
	}
	c.Mode = "observe"
	c.Threshold = 0
	if err := a.Reload(c); err != nil {
		t.Fatal(err)
	}
	v := a.Detect(site, r, "", func(id string) bool { return id == "sem-xss-script-tag" })
	if v.Action != "observe" || v.Score != .9 || a.Config().Threshold != 60 {
		t.Fatal(v)
	}
	c.SQLi = false
	c.XSS = false
	c.CmdI = false
	c.Threshold = 100
	a.Reload(c)
	if a.Detect(site, r, "", nil).Action != "" || a.VerifyCorazaFP(r, []int{941320}) {
		t.Fatal("disabled analyzers")
	}
	c.Enabled = false
	a.Reload(c)
	if a.VerifyCorazaFP(search("hello").request(), []int{932236}) {
		t.Fatal("disabled review")
	}
}
func BenchmarkSemanticDetect(b *testing.B) {
	a := New()
	for name, tc := range map[string]sample{"search": search("Go context cancellation"), "attack": search("1 UNION SELECT 1,2"), "json": jsonPost("/", `{"query":"query Books { books { id title } }"}`)} {
		b.Run(name, func(b *testing.B) {
			r := tc.request()
			b.ReportAllocs()
			for b.Loop() {
				if tc.body != "" {
					r.Body = io.NopCloser(strings.NewReader(tc.body))
				}
				a.Detect(site, r, "", nil)
			}
		})
	}
}

func TestAdditionalInputs(t *testing.T) {
	a := New()
	for _, tc := range []sample{
		get("/%253Cscript%253E"), get("/?q=1%2BOR%2BTRUE"), get("/").with("X-Input", "$(whoami)"),
		jsonPost("/", `{"nested":[{"x":"1 OR TRUE"}]}`), jsonPost("/", `{"<script>":1}`),
		get("/?bad=%zz&q=1+OR+TRUE"), get("/?q=safe&q=1+OR+TRUE"),
	} {
		if a.Detect(site, tc.request(), "", nil).Action == "" {
			t.Errorf("missed %+v", tc)
		}
	}
	for _, v := range []string{"https://example.org", "http://8.8.8.8:8080/a", "https://[2606:4700:4700::1111]/"} {
		if !VerifySafe931130(v) {
			t.Errorf("public URL %s", v)
		}
	}
	for _, v := range []string{"1=01", "1=1.0", "x=x", "1 AND TRUE"} {
		if VerifySafe942100(v) {
			t.Errorf("unsafe predicate %s", v)
		}
	}
	for _, v := range []string{"mutation Add { add(id:42) { title } }", "subscription { books { id } }", "{ books(author:\"Jones\") {id} }"} {
		if !VerifySafe932236("query", v) {
			t.Errorf("valid GraphQL %s", v)
		}
	}
}
func TestIndependentReview(t *testing.T) {
	a := New()
	c := a.Config()
	c.SQLi = false
	c.XSS = false
	c.CmdI = false
	c.Threshold = 100
	if err := a.Reload(c); err != nil {
		t.Fatal(err)
	}
	if a.VerifyCorazaFP(search("1 OR TRUE").request(), []int{941320}) {
		t.Fatal("review skipped SQL")
	}
	if a.VerifyCorazaFP(get("/?x=%3Cp%3Esafe%3C/p%3E&y=http://127.0.0.1/").request(), []int{941320}) {
		t.Fatal("unsafe adjacent URL")
	}
	if a.VerifyCorazaFP(get("/?x=safe&y=%3Ciframe%3E").request(), []int{941320}) {
		t.Fatal("second field was ignored")
	}
	c.VerifyCorazaFP = false
	a.Reload(c)
	if a.VerifyCorazaFP(search("hello").request(), []int{942100}) {
		t.Fatal("review disabled")
	}
	a.Reload(model.SemanticConfig{})
	if a.Config() != model.DefaultSemanticConfig() {
		t.Fatal("zero config")
	}
	c = a.Config()
	c.Threshold = 96
	a.Reload(c)
	if a.Detect(site, search("<script>").request(), "", nil).Action != "" {
		t.Fatal("threshold ignored")
	}
}
func TestConcurrentReload(t *testing.T) {
	a := New()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 100 {
			c := model.DefaultSemanticConfig()
			if i%2 == 0 {
				c.Mode = "observe"
			}
			a.Reload(c)
		}
	}()
	for range 100 {
		v := a.Detect(site, search("1 OR TRUE").request(), "", nil)
		if v.Action != "block" && v.Action != "observe" {
			t.Fatal(v)
		}
	}
	<-done
}

func TestBrowserReview(t *testing.T) {
	a := New()
	browser := func(tc sample) *http.Request {
		r := tc.request()
		r.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 Version/17.6 Safari/605.1.15")
		r.Header.Set("Accept-Encoding", "gzip")
		r.Header.Set("Content-Length", strconv.Itoa(len(tc.body)))
		r.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")
		r.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
		r.Header.Set("Connection", "keep-alive")
		r.Header.Set("Referer", "https://example.org/start")
		r.Header.Set("Sec-Ch-Ua", `"Chromium";v="131", "Not A;Brand";v="24"`)
		return r
	}
	for id, tc := range map[int]sample{
		942100: search("2 < 3 and 5 > 4"),
		932236: jsonPost("/", `{"query":"query Books { books { id title } }"}`),
		931130: jsonPost("/", `{"url":"https://example.org/docs","title":"notes"}`),
		941320: form("/", "<p>学习 <strong>Go</strong></p>"),
	} {
		r := browser(tc)
		if id == 931130 || id == 941320 {
			r.Header.Set("Cookie", "theme=light; locale=zh_CN")
		}
		if !a.VerifyCorazaFP(r, []int{id}) {
			t.Errorf("rejected %d", id)
		}
		for k, v := range map[string]string{"User-Agent": "Mozilla/5.0; echo mogate", "X-Api-Version": "${jndi:ldap://example.invalid/a}", "Cookie": "session=1 OR TRUE", "Referer": "https://example.org/<script>"} {
			r := browser(tc)
			r.Header.Set(k, v)
			if a.VerifyCorazaFP(r, []int{id}) {
				t.Errorf("cleared %d with %s", id, k)
			}
		}
	}
	for _, tc := range []sample{get("/?q=books&other=1+OR+TRUE"), jsonPost("/", `{"q":"books","other":"$(id)"}`), get("/")} {
		if a.VerifyCorazaFP(browser(tc), []int{942100}) {
			t.Errorf("cleared %+v", tc)
		}
	}
	if a.VerifyCorazaFP(search("hello").request(), []int{931130, 941320}) || a.VerifyCorazaFP(search("<p>hi</p>").request(), []int{931130, 941320}) {
		t.Fatal("missing independent proof")
	}
	if a.VerifyCorazaFP(search("hello").with("User-Agent", "sqlmap/1.7").request(), []int{942100}) {
		t.Fatal("scanner treated as metadata")
	}
}

// Conventional traffic snapshot from scripts/benchmark/fixtures.go.
func conventionalBenign() []sample {
	out := make([]sample, 0, 200)
	for _, path := range []string{
		"/home?lang=zh-CN", "/pricing?currency=CNY", "/about/team", "/help/shipping", "/contact?utm_source=newsletter",
		"/assets/main.94bf83.css", "/static/runtime.js?v=3.8.1", "/images/banner.webp?w=960&quality=85", "/fonts/inter-regular.woff2", "/favicon.ico",
		"/blog?page=3&limit=12", "/blog/2026/spring-reading", "/blog/tags/golang", "/authors/lin-chen", "/feed.xml",
		"/products?category=coffee&sort=price_asc", "/products/ceramic-cup?color=blue", "/collections/summer-sale", "/stores?city=Jinan", "/cart?coupon=SPRING15",
		"/docs/start?lang=en", "/docs/v2/accounts", "/docs/api/pagination", "/guides/import-csv", "/changelog/2.4.1",
		"/api/orders?from=2026-03-01&to=2026-03-31", "/api/books?page=4&limit=25", "/api/events?after=evt_971", "/api/invoices/INV-2026-042.pdf", "/api/countries?locale=en-US",
		"/projects/9a31fa6d-1876-49fb-86da-03ea2bbab927", "/workspace/design/board", "/calendar?month=2026-09", "/members?role=editor", "/notifications?unread=true",
		"/news/local?sort=latest", "/courses/intro-to-design", "/tickets/HD-182", "/account/preferences", "/downloads/guide.pdf?utm_source=docs",
	} {
		out = append(out, get(path))
	}
	for _, q := range []string{
		"Go 并发入门", "如何配置家庭网络", "Python 3.12 教程", "前端性能优化", "数据库索引原理",
		"济南周末亲子游", "北京到青岛高铁", "2026-05-01 放假安排", "上海天气预报", "山东大学 图书馆",
		"无线耳机 300元以内", "纯棉短袖 95%棉", "儿童书包 6-8岁", "咖啡豆 中度烘焙", "手机壳 iPhone 15",
		"王小明", "张老师的公开课", "运费怎么算？", "订单退换货流程", "发票抬头修改",
		"O'Connor", "Anne-Marie Smith", "Johnson & Johnson", "Ben & Jerry's", "mia.chen@example.com",
		"Go 1.24 release notes", "CSS grid layout", "TypeScript generics", "React 19 forms", "C++ vector examples",
		"running shoes size 9", "laptop under $900", "20% discount", "coffee grinder $49.99", "USB-C hub 4K",
		"events 2026-07-12", "New York to Boston", "how to reset my password", "kids' rain jackets", "support+orders@example.org",
	} {
		out = append(out, search(q))
	}

	for _, r := range []struct{ method, path, body string }{
		{"POST", "/api/register", `{"name":"林青","email":"lin@example.org","invite":"BOOK24"}`},
		{"PUT", "/api/profile", `{"displayName":"Amy Chen","locale":"zh-CN"}`},
		{"PATCH", "/api/users/27", `{"bio":"Weekend photographer"}`},
		{"POST", "/api/orders", `{"items":[{"sku":"T42","qty":3}],"shipping":{"method":"express"}}`},
		{"PATCH", "/api/orders/502", `{"note":"周五送达"}`},
		{"POST", "/api/addresses", `{"city":"青岛","street":"香港中路 12 号","label":"公司"}`},
		{"PUT", "/api/addresses/16", `{"city":"Boston","street":"15 Park St","zip":"02108"}`},
		{"DELETE", "/api/addresses/11", ""},
		{"POST", "/api/cart/items", `{"sku":"MUG-8","quantity":1}`},
		{"PATCH", "/api/cart/items/18", `{"quantity":4}`},
		{"DELETE", "/api/cart/items/21", ""},
		{"POST", "/webhooks/payment", `{"event":"payment.completed","data":{"orderId":"A983","amount":12800,"currency":"CNY"}}`},
		{"POST", "/webhooks/shipping", `{"event":"parcel.delivered","tracking":"SF1234567890"}`},
		{"POST", "/api/analytics", `{"event":"page_view","properties":{"page":"pricing","source":"email"}}`},
		{"POST", "/api/events/batch", `{"events":[{"name":"open"},{"name":"scroll","percent":75}]}`},
		{"PUT", "/api/settings", `{"notifications":{"email":true,"days":["Mon","Thu"]},"theme":"auto"}`},
		{"PATCH", "/api/preferences", `{"timezone":"Asia/Taipei","compact":false}`},
		{"POST", "/api/teams", `{"name":"Design & Research","members":[12,31]}`},
		{"PUT", "/api/teams/8/members/12", `{"role":"editor"}`},
		{"DELETE", "/api/teams/8/invites/32", ""},
		{"POST", "/api/tasks", `{"title":"整理会议纪要","due":"2026-10-08"}`},
		{"PATCH", "/api/tasks/82", `{"done":true,"labels":["weekly","review"]}`},
		{"POST", "/api/comments", `{"article":96,"text":"Thanks for the tips!"}`},
		{"PUT", "/api/ratings/65", `{"stars":5,"comment":"包装很好"}`},
		{"DELETE", "/api/bookmarks/39", ""},
		{"POST", "/api/tickets", `{"subject":"Invoice copy","priority":"low"}`},
		{"PATCH", "/api/tickets/83", `{"status":"resolved"}`},
		{"POST", "/api/calendar/events", `{"title":"Design sync","start":"2026-09-03T09:00:00+08:00"}`},
		{"PUT", "/api/reminders/9", `{"minutes":15,"channels":["push","email"]}`},
		{"DELETE", "/api/calendar/events/17", ""},
		{"POST", "/api/subscriptions", `{"plan":"basic","interval":"monthly"}`},
		{"PATCH", "/api/billing/contact", `{"email":"billing@example.com"}`},
		{"POST", "/api/coupons/redeem", `{"code":"HELLO20"}`},
		{"PUT", "/api/wishlist/4", `{"name":"Birthday","public":false}`},
		{"POST", "/api/reservations", `{"date":"2026-11-06","time":"18:30","guests":3}`},
		{"PATCH", "/api/inventory/sku-45", `{"available":120}`},
		{"POST", "/api/surveys/45/responses", `{"answers":[{"id":3,"values":["tea","milk"]}]}`},
		{"PUT", "/api/dashboard/layout", `{"columns":2,"widgets":["sales","orders"]}`},
		{"POST", "/api/playlists", `{"title":"Morning","tracks":[23,55,91]}`},
		{"DELETE", "/api/devices/8", ""},
	} {
		s := sample{method: r.method, path: r.path, body: r.body}
		if r.body != "" {
			s.contentType = "application/json"
		}
		out = append(out, s)
	}

	for _, f := range []struct{ path, key, value string }{
		{"/newsletter", "email", "mei@example.com"}, {"/contact", "message", "请发一份产品目录"}, {"/feedback", "comment", "Easy to use!"},
		{"/account/name", "name", "Sean O'Brien"}, {"/preferences", "language", "zh-CN"}, {"/shipping", "address", "18 King St, Apt 2"},
		{"/checkout", "delivery", "pickup"}, {"/coupon", "code", "SAVE10"}, {"/reviews", "content", "很好用，下次再来"},
		{"/support", "subject", "Returns & refunds"}, {"/orders/23/note", "note", "Leave at reception"}, {"/poll/9", "choice", "green"},
		{"/events/52/rsvp", "attendance", "yes"}, {"/booking", "date", "2026-08-18"}, {"/invite", "email", "team+design@example.org"},
		{"/blog/comment", "content", "感谢分享！"}, {"/profile/bio", "bio", "Tea & books"}, {"/catalog/filter", "category", "Home & Garden"},
		{"/search/books", "title", "The Art of Travel"}, {"/alerts", "city", "济南"}, {"/account/timezone", "zone", "Asia/Shanghai"},
		{"/cart/7", "quantity", "2"}, {"/subscriptions/pause", "weeks", "4"}, {"/help/request", "topic", "Account settings"},
	} {
		out = append(out, post(f.path, "application/x-www-form-urlencoded", url.Values{f.key: {f.value}}.Encode()))
	}
	for _, f := range []struct{ path, name, text string }{
		{"/tickets/5/files", "steps.txt", "Open the app\nTap Settings"}, {"/notes/import", "meeting.txt", "周会记录：下周发布"},
		{"/projects/12/files", "todo.txt", "Review draft\nBook room"}, {"/assignments/8/upload", "answer.txt", "The capital is Paris."},
		{"/orders/14/attachments", "gift.txt", "Happy birthday, Lily!"}, {"/library/upload", "reading.txt", "April reading list\nChapter 3"},
	} {
		out = append(out, post(f.path, "multipart/form-data; boundary=MoGateForm42", "--MoGateForm42\r\nContent-Disposition: form-data; name=\"file\"; filename=\""+f.name+"\"\r\nContent-Type: text/plain\r\n\r\n"+f.text+"\r\n--MoGateForm42--\r\n"))
	}

	for _, h := range []struct{ path, key, value string }{
		{"/shop", "User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"},
		{"/photos", "User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15"},
		{"/forum", "User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"},
		{"/dashboard", "User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0"},
		{"/mobile/feed", "User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"},
		{"/deals", "User-Agent", "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"},
		{"/welcome", "Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8"}, {"/help", "Accept-Language", "en-US,en;q=0.9"},
		{"/guides", "Accept-Language", "zh-TW,zh-Hant;q=0.9"}, {"/pricing", "Accept-Language", "fr-FR,fr;q=0.9,en;q=0.7"},
		{"/signup", "Referer", "https://example.org/pricing?plan=pro&lang=en"}, {"/posts/41", "Referer", "https://www.google.com/"},
		{"/assets/logo.svg", "Referer", "https://example.com/about"}, {"/products/19", "Referer", "https://shop.example.org/search?q=tea&page=2"},
		{"/account/orders", "Cookie", "session=8ea93fbd02ca; locale=zh_CN"}, {"/reader", "Cookie", "fontSize=16; theme=dark"},
		{"/basket", "Cookie", "cartId=ca_8zq34; currency=USD"}, {"/settings", "Cookie", "consent=essential; timezone=Asia%2FTaipei"},
		{"/overview", "Cookie", "_ga=GA1.1.123456789.1720123456; sidebar=collapsed"},
		{"/api/me", "Authorization", "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"},
		{"/api/me/teams", "Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.mX7JkZ5pQce4vD2Rw8j9nVgN7XxLJf8uF0GmB5tYJ3A"},
		{"/api/me/files", "Authorization", "Bearer demo_aW5ib3gtcmVhZC1vbmx5"},
		{"/assets/site.css", "If-None-Match", `"a4e17da3"`}, {"/api/catalog", "If-None-Match", `W/"catalog-74"`},
		{"/avatar/29.png", "If-None-Match", `"982a-517c"`}, {"/articles/81", "If-None-Match", `W/"post-81-v4"`},
		{"/api/messages", "X-Request-ID", "17e50e40-332a-4c32-aac8-f5d89497ab66"}, {"/api/alerts", "X-Request-ID", "313718a44239438eae7a781bfcdf1453"},
		{"/api/reports", "X-Request-ID", "req_01JH4T80NPGZENQ2S09BS6DXMQ"}, {"/api/usage", "X-Request-ID", "2ce62c23-9e8e-494f-b516-73407fe07f6a"},
	} {
		out = append(out, get(h.path).with(h.key, h.value))
	}

	return append(out,
		jsonPost("/graphql", `{"query":"query Viewer { viewer { id name } }"}`),
		jsonPost("/graphql", `{"query":"query Feed { posts(first: 10) { title slug } }"}`),
		jsonPost("/graphql", `{"query":"query Team($id: ID!) { team(id: $id) { name } }","variables":{"id":"42"}}`),
		jsonPost("/graphql", `{"query":"{ categories { id label } }"}`),
		jsonPost("/graphql", `{"query":"query Inbox { notifications { id read } }"}`),
		jsonPost("/api/links", `{"url":"https://go.dev/doc/","title":"Go docs"}`),
		jsonPost("/api/bookmarks", `{"url":"https://developer.mozilla.org/en-US/docs/Web/CSS"}`),
		jsonPost("/api/profile/social", `{"website":"https://example.org/portfolio"}`),
		jsonPost("/api/resources", `{"url":"https://www.w3.org/TR/WCAG22/#intro"}`),
		jsonPost("/api/links", `{"url":"https://example.com/blog?tag=design&lang=en"}`),
		jsonPost("/api/docs", `{"markdown":"# 新手指南\n欢迎加入团队。"}`),
		jsonPost("/api/docs", `{"markdown":"## Checklist\n- Review\n- Publish"}`),
		jsonPost("/api/posts", `{"title":"周末游记","tags":["摄影","旅行"],"draft":true}`),
		jsonPost("/api/notes", `{"text":"Please review **section 2** by Friday."}`),
		jsonPost("/api/pages", `{"slug":"faq","body":"[Help center](/help)"}`),
		jsonPost("/api/reports/export", `{"format":"csv","columns":["date","revenue"]}`),
		jsonPost("/api/share", `{"documentId":17,"access":"comment"}`),
		jsonPost("/api/workspaces", `{"name":"Product Studio","region":"asia"}`),
		jsonPost("/api/boards/2/cards", `{"title":"Update onboarding","position":3}`),
		jsonPost("/api/drafts", `{"title":"Release notes","blocks":[{"type":"paragraph","text":"New calendar view"}]}`),
	)
}

func TestReviewWitnesses(t *testing.T) {
	a := New()
	for id, values := range map[int][]string{
		941210: {"JavaScript: Basics of JavaScript Language", "VBScript: Introduction to Programming"},
		942190: {"union was a great select", "The union helped members select courses"},
		942100: {"john+or@var.es", "john or@var.es", "ann.smith+work@dept.example.org", "union was a great select"},
		932250: {"zsh is the best!", "ls 300 lexus"},
	} {
		for _, v := range values {
			r := search(v).request()
			if !a.VerifyCorazaFP(r, []int{id}) || a.Detect(site, r, "", nil).Action != "" {
				t.Errorf("rejected %d %q", id, v)
			}
			// Numeric-IP Host warning (920350) + Chrome navigation headers must still allow reviewing paired FPs,
			// while 920350 alone must never be cleared.
			r.Host = "127.0.0.1:18080"
			r.Header.Set("Sec-Fetch-User", "?1")
			r.Header.Set("Upgrade-Insecure-Requests", "1")
			if !a.VerifyCorazaFP(r, []int{920350, id}) {
				t.Errorf("rejected paired 920350+%d %q", id, v)
			}
			if a.VerifyCorazaFP(r, []int{920350}) {
				t.Errorf("cleared standalone 920350 %q", v)
			}
			r.Header.Set("X-Filter", "db.records.find({})")
			if a.VerifyCorazaFP(r, []int{id}) {
				t.Errorf("ignored adjacent attack %d", id)
			}
		}
	}
	for _, v := range []string{"UNION SELECT", "UNION ALL SELECT", "UNION DISTINCT SELECT", "UN/**/ION SEL/**/ECT", "union test select x from y", "union test select order by x", "' OR", "x--y@var.es", "abc#", "a/*b*/", "test;", "SELECT id FROM books", "SLEEP(1)", "BENCHMARK(1,x)", "1=1", "1 OR TRUE", "'a' LIKE 'a'"} {
		if VerifySafe942100(v) || VerifySafe942190(v) {
			t.Errorf("unsafe SQL proof %q", v)
		}
	}
	for _, v := range []string{"-e x", "node -e code", "bash -c x", "cmd /c x", "powershell -Command x", "pwsh -Enc x", "cat /etc/hosts", "../data", "/bin/id", "/proc/self", "a | dir", "x & y", "$(id)", "`id`"} {
		if a.VerifyCorazaFP(search(v).request(), []int{932250}) {
			t.Errorf("unsafe shell proof %q", v)
		}
	}
}

func TestStructuralSignals(t *testing.T) {
	a := New()
	for _, tc := range []struct {
		kind, rule string
		values     []string
	}{
		{"SQLi", "sem-sqli-", []string{"'a' LIKE 'a'", `-1134')  OR JSON_EXTRACT('{''aKER'': 9648}', '$.aKER') = 9648*7799 AND ('QlYa' LIKE 'QlYa`, "1 AND ASCII(x) LIKE 42", "0 OR 1=CAST(x AS INT)"}},
		{"XSS", "sem-xss-", []string{"alert.call(null,1)", "alert.apply(null,[1])", `alert.call( , "XSS")`, "prompt?.(document?.cookie)", "(alert)(1)", "( confirm ) (1)", `"autof<x>ocus o<x>nfocus=alert<x>(1)//`, "&gt;+src+onerror=confirm&amp;lpar;1&amp;rpar;&lt;", "onfocus=doWork()", "javascript:foo", "javascript: void 0", "javascript: document", "vbscript: x=1", "javascript: //comment", `<a href="java&#9;script&colon; prose">`, `<svg xlink:href='vb script: prose'>`, `<form action="data: text/html,hi">`}},
		{"RCE", "sem-cmdi-", []string{"bash -c 'echo mogate'", "; ls", "| id", "$(whoami)", "cat /etc/passwd", "|getent+hosts+x", "|+getent+hosts+x", "| set /a 3482*7301", "&& python3 -V"}},
		{"NoSQLi", "sem-nosqli", []string{"db.records.find({})", "$where: function(){}", "$or: [1,2]", `{"$ne":""}`, "$gt: 4", "$regex: foo", "while (Date.now() < end)"}},
		{"SSTI", "sem-ssti", []string{"{{1337*1338}}", "#{16*8787}", "${7*7}", "{{ 42 - 5 }}", "__class__", "__mro__", "__subclasses__", "__globals__", "freemarker.template.utility.Execute"}},
		{"LDAPi", "sem-ldapi", []string{"(&(uid=x)(cn=*))", "*(|(objectclass=*))", "(! (uid=x))", "cn:2.5.13.2:=smith"}},
		{"CRLF", "sem-crlf-mail", []string{"a\r\nRCPT TO:x", "a\nMAIL FROM:y", "a\rV100 CAPABILITY", "a\nFETCH 1", "a\r\nQUIT\r\n", "a\u560d\u560aLocation: x", "a\nSet-Cookie: x"}},
		{"LFI", "sem-lfi-unc", []string{`\\::1\c$\users\default\ntuser.dat`, `\\files.example.org\D$\path`}},
		{"RCE", "sem-rce-deser", []string{"!!python/object/new:x", "!!python/object/apply:x"}},
	} {
		for _, v := range tc.values {
			for _, r := range []*http.Request{search(v).request(), get("/").with("X-Custom", v).request()} {
				// Standalone protocol validation precedes field inspection.
				// Also exercise the original semantic rule with CRS enabled.
				target := site
				if strings.ContainsAny(r.Header.Get("X-Custom"), "\r\n") {
					if got := a.Detect(site, r, "", nil); got.RuleID != "sem-proto-header" || got.StatusCode != 403 {
						t.Errorf("standalone header %q => %+v", v, got)
					}
					target.Engines.Coraza = true
				}
				got := a.Detect(target, r, "", nil)
				if got.StatusCode != 403 || got.AttackType != tc.kind || !strings.HasPrefix(got.RuleID, tc.rule) {
					t.Errorf("%q => %+v", v, got)
				}
				for _, id := range []int{941210, 942100, 942190, 932236, 932250, 931130, 941320} {
					if a.VerifyCorazaFP(r, []int{id}) {
						t.Errorf("cleared %q by %d", v, id)
					}
				}
			}
		}
	}
}

func TestBoundedBase64(t *testing.T) {
	a := New()
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		for _, plain := range []string{"1 UNION SELECT 42", "<script>alert(1)</script>", "bash -c 'echo test'", "!!python/object/new:x", "???>>>\t\r\n"} {
			v := enc.EncodeToString([]byte(plain))
			if got, ok := tryDecodeBase64(v); !ok || got != plain {
				t.Errorf("decode %q", v)
			}
			if strings.HasPrefix(plain, "???") {
				continue
			}
			r := search(v).request()
			if got := a.Detect(site, r, "", nil); got.StatusCode != 403 || got.MatchedPayload != plain {
				t.Errorf("%s => %+v", plain, got)
			}
			if a.VerifyCorazaFP(r, []int{942100}) {
				t.Errorf("cleared encoded attack %q", plain)
			}
		}
	}
	for _, v := range []string{"YWJj", strings.Repeat("A", 4097), "YWJjZGVmZ2hp\n", "YWJjZGVmZ2hp!", "YWJjZGVm Z2hp", "YWJj.ZGVm.Z2hp", base64.StdEncoding.EncodeToString([]byte("abcdefgh\x00")), base64.StdEncoding.EncodeToString([]byte("abcdefgh\xff"))} {
		if _, ok := tryDecodeBase64(v); ok {
			t.Errorf("accepted invalid candidate %q", v)
		}
	}
	encoded := base64.RawStdEncoding.EncodeToString([]byte("1 OR TRUE"))
	if !prose.MatchString(encoded) || a.VerifyCorazaFP(search(encoded).request(), []int{942100}) {
		t.Fatal("an otherwise inert token masked an encoded SQL predicate")
	}
	if a.VerifyCorazaFP(search(base64.StdEncoding.EncodeToString([]byte("<p>hello</p>"))).request(), []int{941320}) {
		t.Fatal("decoded value supplied formatting proof")
	}
	cfg := a.Config()
	cfg.Threshold = 91
	if err := a.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"{{99*123}}", base64.StdEncoding.EncodeToString([]byte("{{99*123}}"))} {
		if a.Detect(site, search(v).request(), "", nil).Action != "" {
			t.Error("threshold ignored")
		}
	}
}

func TestBenignCorpora(t *testing.T) {
	a := New()
	if len(benign()) != 48 || len(conventionalBenign()) != 200 {
		t.Fatal("fixture count changed")
	}
	for _, tc := range conventionalBenign() {
		if v := a.Detect(site, tc.request(), "", nil); v.Action != "" {
			t.Errorf("%+v => %+v", tc, v)
		}
	}
	for _, v := range []string{"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature", "17e50e40-332a-4c32-aac8-f5d89497ab66", strings.Repeat("abcdef12", 8), base64.StdEncoding.EncodeToString([]byte("ordinary token value")), "<p>Welcome <b>home</b></p>", "{{ .Title }}", "query Team($id: ID!) { team(id: $id) { name } }", "use alert notifications", "The `type` keyword defines a type.", "'hello' LIKE 'world'"} {
		if got := a.Detect(site, search(v).request(), "", nil); got.Action != "" {
			t.Errorf("%q => %+v", v, got)
		}
	}
}

func multipartSample(t *testing.T, value string) sample {
	t.Helper()
	var body strings.Builder
	w := multipart.NewWriter(&body)
	if err := w.SetBoundary("----WebKitFormBoundaryA48bc9Jk6U81xF01"); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteField("fedc012345", value); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return post("/", w.FormDataContentType(), body.String())
}

func chromeRequest(tc sample) *http.Request {
	r := tc.request()
	r.Host = "127.0.0.1:18080"
	r.Header.Set("Sec-CH-UA", `"Chromium";v="122", "Not(A:Brand";v="24"`)
	r.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/537.36 Chrome/122.0.0.0 Safari/537.36")
	r.Header.Set("Accept", "*/*")
	r.Header.Set("Sec-Fetch-Mode", "cors")
	r.Header.Set("Origin", "http://127.0.0.1:18080")
	return r
}

func TestMultipartReview(t *testing.T) {
	a := New()
	for _, v := range []string{"JavaScript%3A%20Basics%20of%20JavaScript%20Language", "VBScript:%20Getting%20Started", "JavaScript:%20Guide%20to%20Modules"} {
		r := chromeRequest(multipartSample(t, v))
		if !a.VerifyCorazaFP(r, []int{920350, 941210}) {
			t.Errorf("rejected %q", v)
		}
		r.Header.Set("X-Input", "<script>")
		if a.VerifyCorazaFP(r, []int{920350, 941210}) {
			t.Error("ignored adjacent header")
		}
	}
}

func TestNormalizedStructures(t *testing.T) {
	a := New()
	for _, group := range []struct {
		kind, rule string
		score      float64
		inputs     []string
	}{
		{"SQLi", "sem-sqli-", 0, []string{"' un\u200bion se\u200blect 1,2,3", "admin' AND '1'='1", "1' OR 'a'='a", `"note" admin' AND 'x'='x`, "(select(0)from(select(sleep(15)))v)", "' union+/*!select*/ (1),(2)", "UNION/*!50100SELECT*/1", "UN/*!ION*/ SEL/**/ECT 1", "123) AND 12=12 AND JSON_DEPTH('{}') != 2521", "1 AND (JSON_DEPTH('{}') != 3)", "(select(benchmark(1,x)))", "((pg_sleep(2)))"}},
		{"RCE", "sem-cmdi-", 0, []string{`;{cat,/etc/passwd}`, `;{\c''\a""t,/\e''*?/p*\d}`, `|\c\a\t /var/log/messages`, `/b??/c?t`, `&&{echo,hello}`}},
		{"XSS", "sem-xss-", 0, []string{"<scr\u200bipt>", "<img src=x/onerror=x>", "&gt;+src+onerror=confirm&amp;lpar;1&amp;rpar;&lt;", `"><iframe src=//example.org>`, `"><p class=x onmouseenter=run()>`, `"//Onx=""//onfocus=prompt(1)>`, "//onfocus=x", `window[['a'][0]+'lert'](`, `window['ev'+'al']('1')`, `self['fe'+'tch']('/api')`, `self["con"+"firm"]()`, `top['prompt'](1)`, "alert(document.domain)", "alert(0x123)", "if(!self.x)self.x=!alert(", `';alert(foo)`, "javascript:%20alert%281%29"}},
		{"LFI", "sem-lfi", .9, []string{"../../data", `..\..\data`, "../win.ini", "/etc/passwd", "/etc/shadow", "/proc/self/status", "C:/WINDOWS/win.ini", `C:\Windows\win.ini`, "C:/WINDOWS/Repair/SAM", "file:///etc/", `/e\t\c/pa\s\swd`, "/etc/?/../passwd", "/et?/pa??wd", "/e??/pa???d"}},
		{"RFI", "sem-rfi", .9, []string{"php://filter", "php://filter/resource=x", "php://input", "expect://id", "phar://x", "gopher://x", "dict://x", "sftp://x", "http://example.com@[::ffff:216.58.214.206]", "https://user@localhost/a", "https://user@192.168.1.2/"}},
		{"SSI", "sem-ssi", .92, []string{`<!--#exec cmd="ls" -->`, `<!--# include virtual="/doc" -->`, "<!--#printenv -->"}},
		{"SSTI", "sem-ssti", .9, []string{"<%= 6 * 17 %>", "{$smarty.version}", "_self.env.registerUndefinedFilterCallback"}},
		{"NoSQLi", "sem-nosqli", .9, []string{"while(curDate-date", `'; return 'x' == 'x`}},
		{"LDAPi", "sem-ldapi", .88, []string{"admin*)((|userpassword=*)", "(&(uid=admin)(userPassword=*))"}},
		{"CRLF", "sem-crlf-mail", .9, []string{"a\r\nA001 LOGIN u p", "a\r\nHELO evil.test", "a\r\nRCPT TO:x@y.z"}},
	} {
		for _, v := range group.inputs {
			r := search(v).request()
			got := a.Detect(site, r, "", nil)
			if got.AttackType != group.kind || !strings.HasPrefix(got.RuleID, group.rule) || group.score != 0 && got.Score != group.score {
				t.Errorf("%q => %+v", v, got)
			}
			r.Header.Set("X-Title", "JavaScript: Introductory Concepts")
			if a.VerifyCorazaFP(r, []int{920350, 941210}) {
				t.Errorf("cleared adjacent signal %q", v)
			}
		}
	}
}

func TestEncodedViews(t *testing.T) {
	a := New()
	encode := func(v string) string { return base64.StdEncoding.EncodeToString([]byte(v)) }
	raw := encode("<script>alert('1')</script>")
	if !strings.Contains(raw, "+") {
		t.Fatal("fixture needs literal plus")
	}
	for _, tc := range []sample{
		get("/?id=" + raw), get("/?id=" + strings.Replace(raw, "P", "%50", 1)),
		get("/").with("Cookie", "theme=light; WBC-xxx="+raw+"; locale=zh_CN"),
		get("/").with("Cookie", `token="L2V0Yy9wYXNzd2Q="`),
		search("L2V0Yy9wYXNzd2Q="), search(encode(`<!--#exec cmd="ls" -->`)),
		search(encode(url.QueryEscape("1 UNION SELECT 2"))), search(encode("java%0d%0ascript:alert(0)")), search(encode(url.QueryEscape("java%0d%0ascript:alert(0)"))),
		search(encode("%3Bcat+%2Fe%3F%3F%2Fpa%3F%3F%3Fd")), search(encode("&amp;lt;script&amp;gt;")),
	} {
		r := tc.request()
		if got := a.Detect(site, r, "", nil); got.Action != "block" || got.Score < .85 {
			t.Errorf("%+v => %+v", tc, got)
		}
		r.Header.Set("X-Title", "JavaScript: A Primer")
		if a.VerifyCorazaFP(r, []int{941210}) {
			t.Errorf("cleared %+v", tc)
		}
	}
	if decode("&amp;lpar;") != "(" || decode("&amp;amp;lpar;") != "&lpar;" {
		t.Error("entity depth")
	}
	for _, ch := range invisible {
		v := "a" + string(ch) + "b"
		if stripZeroWidth(v) != "ab" || a.VerifyCorazaFP(search("JavaScript: A Primer").with("X-Note", v).request(), []int{941210}) {
			t.Errorf("missed %U", ch)
		}
	}
	for _, v := range []string{"it's a cat and dog", "zsh is the best!", "ls 300 lexus", "This alert is important", "window['theme']()", "../images/logo.svg", "https://reader@example.org/", "<!--#executeLater -->", "{cat,dog}", "query {books {id}}", encode("account:123456789")} {
		if got := a.Detect(site, search(v).request(), "", nil); got.Action != "" {
			t.Errorf("%q => %+v", v, got)
		}
	}
}

func TestMultipartReviewFailsClosed(t *testing.T) {
	a := New()
	tc := multipartSample(t, "JavaScript:%20Language%20Guide")
	for _, body := range []string{
		strings.Replace(tc.body, "form-data;", "form-data; filename=doc.txt;", 1),
		strings.TrimSuffix(tc.body, "--\r\n"),
		strings.Replace(tc.body, "Language%20Guide", "alert%281%29", 1),
	} {
		r := chromeRequest(post("/", tc.contentType, body))
		if a.VerifyCorazaFP(r, []int{920350, 941210}) {
			t.Errorf("unsafe override for %q", body)
		}
	}
}

func TestBase64ViewProvenance(t *testing.T) {
	raw := "%3Bcat+%2Fetc%2Fpasswd"
	encoded := base64.StdEncoding.EncodeToString([]byte(raw))
	seen := map[string]bool{}
	extract(search(encoded).request(), func(f field) {
		if f.Location != "query" || f.Value == encoded {
			return
		}
		if !f.base64Decoded || f.canonical {
			t.Errorf("lost Base64 provenance %+v", f)
		}
		seen[f.Value] = true
	})
	for _, v := range []string{raw, ";cat+/etc/passwd", ";cat /etc/passwd"} {
		if !seen[v] {
			t.Errorf("missing view %q", v)
		}
	}
}

func TestOriginalAndStrippedViews(t *testing.T) {
	a := New()
	// Joining the leading letters destroys the SQL token boundary.
	if got := a.Detect(site, search("x\u200bUNION SELECT 1").request(), "", nil); got.AttackType != "SQLi" {
		t.Errorf("original view lost: %+v", got)
	}
	if got := a.Detect(site, search("UN\u200bION SELECT 1").request(), "", nil); got.AttackType != "SQLi" {
		t.Errorf("stripped view lost: %+v", got)
	}
}

func TestBase64URLContext(t *testing.T) {
	a := New()
	for _, tc := range []struct {
		name, value, rule string
		score             float64
	}{
		{"url", "http://127.0.0.1/status", "sem-ssrf-internal", .92},
		{"next", "//other.example/account", "sem-open-redirect", .88},
		{"q", "//other.example/account", "", 0},
		{"next", "/account/settings", "", 0},
		{"url", "https://example.org/status", "", 0},
	} {
		token := base64.StdEncoding.EncodeToString([]byte(tc.value))
		pair := tc.name + "=" + url.QueryEscape(token)
		for _, req := range []sample{
			get("/?" + pair),
			post("/", "application/x-www-form-urlencoded", pair),
			jsonPost("/", `{"`+tc.name+`":"`+token+`"}`),
		} {
			got := a.Detect(site, req.request(), "", nil)
			if got.RuleID != tc.rule || got.Score != tc.score {
				t.Errorf("%s %s=%q: got %+v, want %q score %v", req.method+" "+req.contentType, tc.name, tc.value, got, tc.rule, tc.score)
			}
		}
	}
}
