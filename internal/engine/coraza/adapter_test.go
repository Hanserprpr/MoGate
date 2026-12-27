package coraza

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"mogate/internal/engine/semantic"
	"mogate/internal/model"
)

var config = model.CorazaConfig{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5}
var site = model.Site{ListenPort: 8080, Engines: model.Engines{Coraza: true}}

const client = "192.0.2.42"

func load(t *testing.T, a *Adapter, c model.CorazaConfig, groups ...model.CorazaGroup) {
	t.Helper()
	if err := a.Reload(c, groups); err != nil {
		t.Fatal(err)
	}
}

func query(value string) *http.Request {
	r := httptest.NewRequest("GET", "/search?q="+url.QueryEscape(value), nil)
	r.Header.Set("User-Agent", "MoGate-SelfTest/1.0")
	r.Header.Set("Accept", "*/*")
	return r
}

func TestEmbeddedCRS(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	for _, tc := range []struct{ attack, prefix, value string }{
		{"SQLi", "942", "1 OR 2=2"},
		{"XSS", "941", "<script>/* mogate */</script>"},
		{"LFI", "930", "../mogate-test.txt"},
		{"RCE", "932", "; echo mogate"},
		{"Scanner", "913", "Nikto/2.1.6"},
	} {
		t.Run(tc.attack, func(t *testing.T) {
			r := query(tc.value)
			if tc.attack == "Scanner" {
				r = query("books")
				r.Header.Set("User-Agent", tc.value)
			}
			v := a.Detect(site, r, client, nil)
			if v.Action != "block" || v.StatusCode != 403 || v.Engine != "coraza" || !strings.HasPrefix(v.RuleID, tc.prefix) || v.AttackType != tc.attack || v.RuleMsg == "" || v.MatchedPayload == "" || !strings.Contains(tc.value, v.MatchedPayload) {
				t.Fatalf("bad detection: %+v", v)
			}
		})
	}
	if v := a.Detect(site, query("coffee and tea"), client, nil); v.Action != "" {
		t.Fatal(v)
	}
}

func TestReloadAndGroups(t *testing.T) {
	var a, other Adapter
	groups := []model.CorazaGroup{{ID: "xss", Enabled: true}, {ID: "sqli", Enabled: true}}
	load(t, &a, config, groups...)
	initial := a.current.Load().rules
	groups[0].Hits24h = 7
	slices.Reverse(groups)
	load(t, &a, config, groups...)
	load(t, &other, config, groups...)
	if initial != a.current.Load().rules || initial != other.current.Load().rules {
		t.Fatal("identical effective policy recompiled")
	}

	if err := a.Reload(model.CorazaConfig{Enabled: true, ParanoiaLevel: 5, AnomalyThreshold: 5}, nil); err == nil || initial != a.current.Load().rules {
		t.Fatal("invalid reload changed active rules")
	}
	groups[0].Enabled = false
	_, snapshot := a.Snapshot()
	if !snapshot[0].Enabled || snapshot[0].RuleCount < 1 {
		t.Fatalf("snapshot aliased caller or missing count: %+v", snapshot)
	}
	load(t, &a, config, groups...)
	if initial == a.current.Load().rules || other.RuleCount()-a.RuleCount() != snapshot[0].RuleCount {
		t.Fatal("SQLi toggle ignored")
	}
	if v := a.Detect(site, query("1 OR 2=2"), client, nil); v.Action != "" {
		t.Fatal(v)
	}
	if v := a.Detect(site, query("<script>/* mogate */</script>"), client, nil); v.AttackType != "XSS" {
		t.Fatal(v)
	}
	if v := other.Detect(site, query("1 OR 2=2"), client, nil); v.AttackType != "SQLi" {
		t.Fatal("adjacent snapshot mutated", v)
	}
	groups = nil
	for _, id := range []string{"sqli", "xss", "lfi", "rce", "rfi", "php", "nodejs", "java", "scanner", "protocol"} {
		groups = append(groups, model.CorazaGroup{ID: id})
	}
	load(t, &a, config, groups...)
	for _, g := range GroupCounts(groups) {
		if g.RuleCount < 1 {
			t.Errorf("no rules for %s", g.ID)
		}
	}
	for prefix := range categories {
		if strings.Contains(a.current.Load().rules.key, "REQUEST-"+strconv.Itoa(prefix)+"-") {
			t.Errorf("disabled group loaded: %d", prefix)
		}
	}
}

func TestExceptionsAndThreshold(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	scanner := func(value string) *http.Request {
		r := query(value)
		r.Header.Set("User-Agent", "Nikto/2.1.6")
		return r
	}
	onlyScanner := func(id string) bool { return id == "913100" }
	if v := a.Detect(site, scanner("book"), client, onlyScanner); v.Action != "" {
		t.Fatalf("single exemption: %+v", v)
	}
	if v := a.Detect(site, scanner("1 OR 2=2"), client, onlyScanner); v.AttackType != "SQLi" {
		t.Fatalf("lost independent match: %+v", v)
	}
	if v := a.Detect(site, scanner("1 OR 2=2"), client, func(id string) bool { return onlyScanner(id) || strings.HasPrefix(id, "942") }); v.Action != "" {
		t.Fatalf("all detections exempted: %+v", v)
	}
	if v := a.Detect(site, scanner("book"), client, func(id string) bool { return id == "949110" }); v.RuleID != "913100" {
		t.Fatalf("generic evaluator suppressed specific match: %+v", v)
	}
	c := config
	c.AnomalyThreshold = 6
	load(t, &a, c)
	if v := a.Detect(site, scanner("book"), client, nil); v.Action != "" {
		t.Fatalf("anomaly threshold ignored: %+v", v)
	}
	load(t, &a, model.CorazaConfig{})
	if v := a.Detect(site, scanner("book"), client, nil); v.Action != "" {
		t.Fatal("engine disabled", v)
	}
}

func TestBodyInspectionAndReplay(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	var upload bytes.Buffer
	writer := multipart.NewWriter(&upload)
	file, err := writer.CreateFormFile("upload", "test.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = file.Write(bytes.Repeat([]byte("x"), maxNonFile+1024)); err != nil {
		t.Fatal(err)
	}
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, media, body, attack string
		status                    int
	}{
		{"JSON", "application/json", `{"q":"1 OR 2=2"}`, "SQLi", 403},
		{"Form", "application/x-www-form-urlencoded", "q=" + url.QueryEscape("<script>/* mogate */</script>"), "XSS", 403},
		{"JSONBenign", "application/json", `{"q":"books"}`, "", 0},
		{"MultipartUpload", writer.FormDataContentType(), upload.String(), "", 0},
		{"LargeFormField", "application/x-www-form-urlencoded", "q=" + strings.Repeat("x", maxNonFile), "WAF", 413},
		{"OversizeChunked", "application/octet-stream", strings.Repeat("x", maxBody+500), "WAF", 413},
		{"Redacted", "application/json", `{"password":"1 OR 2=2"}`, "SQLi", 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/submit", strings.NewReader(tc.body))
			r.Header.Set("Content-Type", tc.media)
			r.Header.Set("User-Agent", "Browser")
			r.Header.Set("Accept", "*/*")
			r.Header.Set("Content-Length", strconv.Itoa(len(tc.body)))
			if tc.name == "OversizeChunked" {
				r.ContentLength = -1
				r.Header.Del("Content-Length")
				r.TransferEncoding = []string{"chunked"}
			}
			v := a.Detect(site, r, client, nil)
			if v.AttackType != tc.attack || v.StatusCode != tc.status {
				t.Fatalf("unexpected verdict: %+v", v)
			}
			if tc.name == "Redacted" && v.MatchedPayload != "[redacted]" {
				t.Fatalf("secret exposed: %+v", v)
			}
			b, err := io.ReadAll(r.Body)
			if err != nil || string(b) != tc.body {
				t.Fatalf("body replay failed: %v", err)
			}
		})
	}
}

func TestConcurrentReload(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() {
			for range 12 {
				if v := a.Detect(site, query("1 OR 2=2"), client, nil); v.AttackType != "SQLi" {
					t.Errorf("lost active policy: %+v", v)
					return
				}
			}
		})
	}
	load(t, &a, config, model.CorazaGroup{ID: "scanner"})
	load(t, &a, config)
	wg.Wait()
}

func TestFPVerifierScope(t *testing.T) {
	var a Adapter
	if err := a.ReloadPolicy(model.Policy{Coraza: config, Patches: model.DefaultPatches()}); err != nil {
		t.Fatal(err)
	}
	var got []int
	a.SetFPVerifier(func(_ model.Site, r *http.Request, ids []int) bool {
		got = slices.Clone(ids)
		return slices.Equal(ids, []int{942100})
	})
	r := query("2 < 3 and 5 > 4")
	r.Header.Set("User-Agent", "Nikto/2.1.6")
	if v := a.Detect(site, r, client, nil); v.Action != "block" || !slices.Contains(got, 913100) || !slices.Contains(got, 942100) {
		t.Fatal(v, got)
	}
	if v := a.Detect(site, r, client, func(id string) bool { return id == "913100" }); v.Action != "" || !slices.Equal(got, []int{942100}) {
		t.Fatal(v, got)
	}
	got = nil
	xml := httptest.NewRequest("POST", "/", strings.NewReader(`<!DOCTYPE test SYSTEM "https://example.invalid/test.dtd"><test/>`))
	xml.Header.Set("Content-Type", "application/xml")
	large := httptest.NewRequest("POST", "/", strings.NewReader("x"))
	large.ContentLength = maxBody + 1
	for id, r := range map[string]*http.Request{
		"710004":           httptest.NewRequest("GET", "/.env", nil),
		"uri-null-byte":    query("a\x00b"),
		"xxe-external-dtd": xml,
		"request-body":     large,
	} {
		if v := a.Detect(site, r, client, nil); v.RuleID != id || got != nil {
			t.Fatalf("want unreviewed %s: %+v %v", id, v, got)
		}
	}
	a.SetFPVerifier(nil)
	if v := a.Detect(site, query("2 < 3 and 5 > 4"), client, nil); v.Action != "block" {
		t.Fatal(v)
	}
}

func TestSemanticReviewHTTP(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	sem := semantic.New()
	both := site
	both.Engines.Semantic = true
	var ids []int
	a.SetFPVerifier(func(_ model.Site, r *http.Request, matched []int) bool {
		ids = slices.Clone(matched)
		return sem.VerifyCorazaFP(r, matched)
	})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, detect := range []func(model.Site, *http.Request, string, func(string) bool) model.Verdict{a.Detect, sem.Detect} {
			if v := detect(both, r, client, nil); v.Action == "block" {
				http.Error(w, v.RuleID, v.StatusCode)
				return
			}
		}
		w.WriteHeader(http.StatusOK)
	})
	for _, tc := range []struct {
		value string
		want  int
	}{
		{"JavaScript: Basics of JavaScript Language", 200}, {"union was a great select", 200}, {"john+or@var.es", 200}, {"john or@var.es", 200}, {"zsh is the best!", 200}, {"ls 300 lexus", 200},
		{"javascript: alert(1)", 403}, {"UNION ALL SELECT 1", 403}, {"|getent+hosts+x", 403}, {"| set /a 3482*7301", 403}, {"cat /etc/passwd", 403},
	} {
		ids = nil
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, query(tc.value))
		t.Logf("%q HTTP %d reviewed %v", tc.value, w.Code, ids)
		if w.Code != tc.want || tc.want == 200 && len(ids) == 0 {
			t.Errorf("unexpected response %s", w.Body)
		}
	}
}

func TestExternalXMLAndTemplateExpressions(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	for _, v := range []string{"{{1337*1338}}", "#{16*8787}", "${7*7}", "{{ 122 + 99 }}", "#{ 8 / 2 }", "${42-5}"} {
		if got := a.Detect(site, query(v), client, nil); got.RuleID != "200004" || got.StatusCode != 403 {
			t.Errorf("%q: %+v", v, got)
		}
	}
	for _, tc := range []struct {
		xml      string
		external bool
	}{
		{`<!DOCTYPE x [<!ELEMENT x ANY><!ENTITY ext SYSTEM "file:///tmp/a">]><x/>`, true},
		{`<!DOCTYPE x PUBLIC "-//Example//DTD Example//EN" "https://evil.invalid/x.dtd"><x/>`, true},
		{`<!DOCTYPE x SYSTEM "//x/x"><x/>`, true},
		{`<xs:include schemaLocation="https://example.org/a.xsd"/>`, true},
		{`<xs:import namespace="urn:a" schemaLocation='file:///tmp/a.xsd'/>`, true},
		{`<x xsi:schemaLocation="urn:a //example.org/a.xsd"/>`, true},
		{`<x xsi:schemaLocation="http://example.org/schema.xsd"/>`, true},
		{`<xs:include namespace="http://evil.invalid/a.xsd"/>`, true},
		{`<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:include namespace="http://evil.invalid/a.xsd"/></xs:schema>`, true},
		{`<xsd:import id="a" namespace = 'ftp://evil.invalid/a.xsd'/>`, true},
		{`<xsd:include namespace="//evil.invalid/a.xsd"/>`, true},
		{`<xs:import namespace="file:///tmp/a.xsd"/>`, true},
		{`<xs:include xmlns:xs="http://www.w3.org/2001/XMLSchema" schemaLocation="local.xsd"/>`, false},
		{`<xs:include schemaLocation="local.xsd"/>`, false},
		{`<x xmlns:xs="http://www.w3.org/2001/XMLSchema"><y>ok</y></x>`, false},
	} {
		r := httptest.NewRequest("POST", "/xml", strings.NewReader(tc.xml))
		r.Header.Set("Content-Type", "application/xml")
		r.Header.Set("User-Agent", "Browser")
		r.Header.Set("Accept", "*/*")
		v := a.Detect(site, r, client, nil)
		if tc.external && (v.RuleID != "xxe-external-dtd" || v.StatusCode != 403) || !tc.external && v.Action != "" {
			t.Errorf("%s: %+v", tc.xml, v)
		}
	}
}

func TestArgumentLimit(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	pairs := func(n int) string { return strings.Repeat("a=1&", n-1) + "a=1" }
	request := func(query, body string) *http.Request {
		r := httptest.NewRequest("POST", "/submit?"+query, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
		r.Header.Set("Content-Length", strconv.Itoa(len(body)))
		r.Header.Set("User-Agent", "Browser")
		r.Header.Set("Accept", "*/*")
		return r
	}
	for _, tc := range []struct{ name, raw, body string }{
		{"query", pairs(1004) + "&q=1+UNION+SELECT+1", ""},
		{"form", "", pairs(1004) + "&q=1+UNION+SELECT+1"},
		{"combined", pairs(500), pairs(501)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := request(tc.raw, tc.body)
			v := a.Detect(site, r, client, nil)
			if v.Engine != "coraza" || v.AttackType != "Protocol" || v.RuleID != "200006" || v.Action != "block" || v.StatusCode != 400 {
				t.Fatalf("overflow: %+v", v)
			}
			if got, err := io.ReadAll(r.Body); err != nil || string(got) != tc.body {
				t.Fatalf("body changed: %d bytes, %v", len(got), err)
			}
		})
	}
	if v := a.Detect(site, request(pairs(500), pairs(499)+"&q=a%26b"), client, nil); v.Action != "" {
		t.Fatalf("at limit: %+v", v)
	}
	except := func(id string) bool { return id == "200006" }
	if v := a.Detect(site, request(pairs(500), pairs(501)), client, except); v.Action != "" {
		t.Fatalf("combined exemption: %+v", v)
	}
	if v := a.Detect(site, request("q=1+OR+2%3D2&"+pairs(500), pairs(500)), client, except); v.AttackType != "SQLi" {
		t.Fatalf("exemption hid SQLi: %+v", v)
	}
}

func TestRequestLocalDirectDenyExemption(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	r := httptest.NewRequest("POST", "/?q=1+OR+2%3D2", strings.NewReader("{"))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Content-Length", "1")
	r.Header.Set("User-Agent", "Browser")
	r.Header.Set("Accept", "*/*")
	if v := a.Detect(site, r, client, nil); v.RuleID != "200002" {
		t.Fatalf("expected parse denial: %+v", v)
	}
	ids := []int{200002}
	view := r.WithContext(WithExemptRuleIDs(r.Context(), ids))
	ids[0] = 942100
	if v := a.Detect(site, view, client, nil); v.AttackType != "SQLi" || v.Action != "block" {
		t.Fatalf("lost later detection: %+v", v)
	}
	r.Body = view.Body
	if v := a.Detect(site, r, client, nil); v.RuleID != "200002" {
		t.Fatalf("exemption escaped request: %+v", v)
	}
}

func TestPredicateOnlyPatchExemption(t *testing.T) {
	var a Adapter
	patch := model.VirtualPatch{Enabled: true, SecLang: `SecRule REQUEST_HEADERS:X-Test "@streq audit" "id:710003,phase:1,t:none,deny,status:403,msg:'Header patch'"`}
	if err := a.ReloadPolicy(model.Policy{Coraza: config, Patches: []model.VirtualPatch{patch}}); err != nil {
		t.Fatal(err)
	}
	r := query("1 OR 2=2")
	r.Header.Set("X-Test", "audit")
	if v := a.Detect(site, r, client, nil); v.RuleID != "710003" {
		t.Fatalf("missing patch denial: %+v", v)
	}
	if v := a.Detect(site, r, client, func(id string) bool { return id == "710003" }); v.AttackType != "SQLi" || v.Action != "block" {
		t.Fatalf("patch exemption hid SQLi: %+v", v)
	}
}
