package semantic

import (
	"compress/gzip"
	"encoding/base64"
	"io"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestSemanticV25SSRF(t *testing.T) {
	a := New()
	for _, host := range strings.Fields(`127.0.0.1 169.254.169.254 10.0.0.1 172.16.0.1 192.168.1.1 0.0.0.0 100.100.100.200 127.1 127.0.1 0 0x7f000001 0x7f.0.0.1 0xa9fea9fe 0177.0.0.1 017700000001 2130706433 2852039166 [::1] [::] [0:0:0:0:0:ffff:127.0.0.1] [::ffff:7f00:1] [fe80::123] [fc00::1] [fd00:ec2::254] LOCALHOST. api.localhost service.local metadata.google.internal metadata.goog instance-data example.com@127.0.0.1 example.com@localhost`) {
		v := "http://" + host + ":8080/path"
		if !isSSRFTarget(v) {
			t.Errorf("unrecognized internal host: %s", v)
		}
		// Verify independent SSRF coverage even when the overlapping RFI rule is disabled.
		if got := a.Detect(site, search(v).request(), "", func(id string) bool { return id == "sem-rfi" }); got.RuleID != "sem-ssrf-internal" || got.Score != .92 {
			t.Errorf("%s: %+v", v, got)
		}
	}
	for _, tc := range []sample{jsonPost("/", `{"url":"http://127.0.0.1#@example.com"}`), form("/", "http://127.1")} {
		if got := a.Detect(site, tc.request(), "", nil); got.RuleID != "sem-ssrf-internal" {
			t.Errorf("%+v: %+v", tc, got)
		}
	}
	for _, host := range strings.Fields("8.8.8.8 172.32.0.1 0x08080808 127.16777216 4294967296 127.0.0.256 127.0.0.1.example.org localhost.example.org [2606:4700:4700::1111] localhost@example.org") {
		if isSSRFTarget("https://" + host + "/localhost") {
			t.Errorf("unexpected SSRF: %s", host)
		}
	}
}

func TestSemanticV25Keys(t *testing.T) {
	a := New()
	for _, op := range strings.Fields("$ne $gt $gte $lt $lte $in $nin $eq $exists $regex $where $expr $elemMatch $or $and $nor $not $function $accumulator") {
		k := url.QueryEscape("user[" + op + "]")
		for _, tc := range []sample{get("/?" + k + "=1"), post("/", "application/x-www-form-urlencoded", k+"=1"), jsonPost("/", `{"user":{"`+op+`":0}}`), jsonPost("/", `{"`+op+`":[]}`)} {
			if got := a.Detect(site, tc.request(), "", nil); got.RuleID != "sem-nosqli-op" || got.Score != .90 {
				t.Errorf("%+v: %+v", tc, got)
			}
		}
	}
}

func TestSemanticV25Redirect(t *testing.T) {
	a := New()
	for _, v := range strings.Fields(`//evil.com /\evil.com \/evil.com \\evil.com https:/\evil.com http:/\evil.com https://trusted.com@evil.com //trusted.com@evil.com https:evil.com http:evil.com`) {
		tc := get("/?next=" + url.QueryEscape(v))
		if got := a.Detect(site, tc.request(), "", nil); got.RuleID != "sem-open-redirect" || got.Score != .88 {
			t.Errorf("%s: %+v", v, got)
		}
	}
	for _, tc := range []sample{jsonPost("/", `{"redirect_uri":"//other.example"}`), post("/", "application/x-www-form-urlencoded", "return_to=%252F%252Fevil.com")} {
		if got := a.Detect(site, tc.request(), "", nil); got.RuleID != "sem-open-redirect" {
			t.Errorf("%+v: %+v", tc, got)
		}
	}
}

func TestSemanticV25Benign(t *testing.T) {
	a := New()
	for _, tc := range []sample{
		get("/redirect?next=/shop?page=1&tag=tea"), jsonPost("/api/links", `{"url":"https://example.invalid/article?id=1&lang=zh"}`),
		get("/?url=https://google.com"), get("/?next=https://example.org/a@b?x=@other.example"), search("//example.org"),
		get("/?page=1&sort=title&items[0]=1&user[name]=test&user[$next]=1"), jsonPost("/", `{"text":"$ne","$next":0}`),
		get("/docs/server-statuses"), get("/docs/backup.sql.txt"), get("/").with("Referer", "http://localhost/"), get("/").with("Origin", "https://example.org"),
	} {
		if got := a.Detect(site, tc.request(), "", nil); got.Action != "" {
			t.Errorf("%+v: %+v", tc, got)
		}
	}
}

func TestSemanticV25Standalone(t *testing.T) {
	a := New()
	hybrid := site
	hybrid.Engines.Coraza = true
	for _, tc := range []sample{get("/").with("User-Agent", "Feroxbuster/2"), get("/").with("User-Agent", "OpenVAS"), get("/repo/.Git/HEAD"), get("/app/actuator/heapdump"), get("/WEB-INF/web.xml"), get("/docker-compose.yml")} {
		if got := a.Detect(site, tc.request(), "", nil); got.Action != "block" {
			t.Errorf("missed %+v", tc)
		}
		if got := a.Detect(hybrid, tc.request(), "", nil); got.RuleID == "sem-sensitive-path" || got.RuleID == "sem-scanner-ua" {
			t.Errorf("hybrid %+v: %+v", tc, got)
		}
	}
	seen := false
	a.Detect(site, get("/.env?user[$ne]=x").request(), "", func(id string) bool {
		if id == "sem-nosqli-op" {
			seen = true
		}
		return false
	})
	if seen {
		t.Error("inspected later fields after score 95")
	}
}

func TestSemanticV25SimpleToken(t *testing.T) {
	for _, v := range strings.Fields("127.0.0.1:8080 /api/v1/books /v2/user_info application/json en-US keep-alive Accept-Encoding") {
		if !simpleToken(v) {
			t.Errorf("slow path: %s", v)
		}
	}
	for _, v := range strings.Fields(`.. // /etc/a /proc/b /bin/sh /usr/c win.ini .ENV .Git php actuator web.xml passwd shadow classLoader __class__ freemarker.template.utility.Execute /setup.action javascript:foo x=y a;b 'x' $(id) <tag>`) {
		if simpleToken(v) {
			t.Errorf("skipped: %s", v)
		}
	}
}

func BenchmarkSemanticV25REST(b *testing.B) {
	a := New()
	r := get("/api/v1/books?page=1&sort=title").with("Connection", "keep-alive").request()
	r.Host = "127.0.0.1:8080"
	r.Header.Set("Accept", "application/json")
	b.ReportAllocs()
	for b.Loop() {
		a.Detect(site, r, "", nil)
	}
}

func TestSemanticV25Transport(t *testing.T) {
	for _, tc := range []struct{ name, value string }{
		{"Accept", "text/html,application/xhtml+xml;q=0.9"},
		{"Accept-Encoding", "br, gzip;q=0.75, deflate"},
		{"Content-Type", "application/json; charset=utf-8"},
	} {
		if !inertHeader(tc.name, tc.value) || inertHeader(tc.name, tc.value+"; $(id)") {
			t.Errorf("incorrect transport classification: %+v", tc)
		}
	}
}

func TestStandaloneBodyGuard(t *testing.T) {
	a := New()
	dual := site
	dual.Engines.Coraza = true
	var compressed strings.Builder
	w := gzip.NewWriter(&compressed)
	if _, err := w.Write([]byte(`{"q":"hello"}`)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	large := strings.Repeat("x", maxBody) + "<script>alert(1)</script>"
	for _, tc := range []struct {
		name  string
		input sample
		rule  string
		code  int
	}{
		{"declared", post("/", "text/plain", large), "sem-body-limit", 413},
		{"chunked", post("/", "text/plain", large), "sem-body-limit", 413},
		{"gzip", jsonPost("/", compressed.String()).with("Content-Encoding", "gzip"), "sem-body-encoding", 415},
		{"unknown", post("/", "text/plain", "hello").with("Content-Encoding", "br"), "sem-body-encoding", 415},
		{"json", jsonPost("/", `{"name":`), "sem-body-malformed", 400},
		{"multipart", post("/", "multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=q\r\n\r\nhello"), "sem-body-malformed", 400},
		{"short", jsonPost("/", "{}"), "sem-body-malformed", 400},
		{"read error", jsonPost("/", "{}"), "sem-body-malformed", 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.input.request()
			switch tc.name {
			case "chunked":
				r.ContentLength = -1
			case "short":
				r.ContentLength++
			case "read error":
				r.Body = io.NopCloser(io.MultiReader(r.Body, readFailure{io.ErrUnexpectedEOF}))
			}
			v := a.Detect(site, r, "", nil)
			if v.Action != "block" || v.Engine != "semantic" || v.AttackType != "Protocol" || v.RuleID != tc.rule || v.StatusCode != tc.code || v.Score != .95 || v.MatchedPayload != "" {
				t.Fatalf("guard: %+v", v)
			}
			if tc.code == 413 {
				want := "Content-Length 声明 " + strconv.Itoa(len(large)) + " 字节"
				if tc.name == "chunked" {
					want = "已读取至少 1048577 字节"
				}
				if !strings.Contains(v.RuleMsg, want) || !strings.Contains(v.RuleMsg, "上限 1 MiB") {
					t.Fatal(v.RuleMsg)
				}
			}
			if v := a.Detect(dual, r, "", nil); v.Action != "" {
				t.Errorf("dual: %+v", v)
			}
			if v := a.Detect(site, r, "", func(id string) bool { return id == tc.rule }); v.Action != "" {
				t.Errorf("exempt: %+v", v)
			}
			got, err := io.ReadAll(r.Body)
			if string(got) != tc.input.body || (tc.name == "read error" && err != io.ErrUnexpectedEOF) || (tc.name != "read error" && err != nil) {
				t.Errorf("replay: %d bytes, %v", len(got), err)
			}
		})
	}
	cfg := a.Config()
	cfg.Mode = "observe"
	cfg.Threshold = 100
	if err := a.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	if v := a.Detect(site, jsonPost("/", "{").request(), "", nil); v.Action != "observe" || v.StatusCode != 400 {
		t.Fatalf("observe: %+v", v)
	}
}

func TestSemanticSensitivePayload(t *testing.T) {
	a := New()
	const attack = "<script>alert(1)</script>"
	for name, tc := range map[string]sample{
		"cookie":        get("/").with("Cookie", "prefs="+attack),
		"authorization": get("/").with("Authorization", "Bearer "+attack),
		"api key":       get("/").with("X-Api-Key", attack),
		"password":      jsonPost("/", `{"password":"`+attack+`"}`),
		"secret":        post("/", "application/x-www-form-urlencoded", "client_secret="+url.QueryEscape(attack)),
		"token":         get("/?token=" + url.QueryEscape(attack)),
		"encoded":       get("/?pwd=" + url.QueryEscape(base64.StdEncoding.EncodeToString([]byte(attack)))),
		"combined":      search("secret=" + attack),
		"protocol":      get("/?token=private%00"),
	} {
		t.Run(name, func(t *testing.T) {
			v := a.Detect(site, tc.request(), "", nil)
			if v.Action != "block" || v.MatchedPayload != "[redacted]" {
				t.Errorf("sensitive match: %+v", v)
			}
		})
	}
	if v := a.Detect(site, search(attack).with("Authorization", "Bearer private").request(), "", nil); v.MatchedPayload != attack {
		t.Fatalf("unrelated header changed match: %+v", v)
	}
}

func TestStandaloneArgumentLimit(t *testing.T) {
	a := New()
	const media = "application/x-www-form-urlencoded; charset=UTF-8"
	pairs := func(n int) string { return strings.Repeat("a=1&", n-1) + "a=1" }
	for _, tc := range []sample{
		get("/?" + pairs(1004) + "&q=1+UNION+SELECT+1"),
		post("/", media, pairs(1001)),
		post("/?"+pairs(500), media, pairs(501)),
	} {
		v := a.Detect(site, tc.request(), "", nil)
		if v.RuleID != "sem-proto-args-limit" || v.StatusCode != 400 || v.Action != "block" || v.AttackType != "Protocol" {
			t.Fatalf("overflow: %+v", v)
		}
	}
	if v := a.Detect(site, post("/?"+pairs(500), media, pairs(500)).request(), "", nil); v.Action != "" {
		t.Fatalf("at limit: %+v", v)
	}
	except := func(id string) bool { return id == "sem-proto-args-limit" }
	if v := a.Detect(site, get("/?"+pairs(1001)).request(), "", except); v.Action != "" {
		t.Fatalf("exempt: %+v", v)
	}
	if v := a.Detect(site, get("/?"+pairs(1004)+"&q=1+UNION+SELECT+1").request(), "", except); v.AttackType != "SQLi" {
		t.Fatalf("exemption hid independent match: %+v", v)
	}
}
