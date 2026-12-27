package semantic

import (
	"mime/multipart"
	"net/netip"
	"strings"
	"testing"
)

func TestStandaloneSQLStructure(t *testing.T) {
	a := New()
	for _, expr := range []string{
		"EXISTS (SELECT 8 + 9)", "round((SELECT 6 * 7))", "quantity IN (SELECT 15)",
		"CASE WHEN price > discount THEN price ELSE discount END",
		"CASE WHEN active IS NULL THEN 12 END",
		"CASE WHEN 5 BETWEEN 4 AND 6 THEN 9 ELSE 7 END",
	} {
		for _, req := range []sample{search(expr), form("/", expr), jsonPost("/", `{"rows":[{"value":"`+expr+`"}]}`)} {
			got := a.Detect(site, req.request(), "", nil)
			if got.AttackType != "SQLi" || got.Score != .9 {
				t.Errorf("%s: %+v", expr, got)
			}
		}
	}
	for _, expr := range []string{"(select a seat)", "(select 2 options)", "chapter on (select 23)", "print((select 6)", "(select 4) examples", "(select)", "case when ready then go end", "CASE WHEN x=4 THEN END", "Case when it rains", "select a lesson", "min(8,9)", "item, price desc"} {
		checkSQLScore(t, expr, 0)
	}
}

func TestTargetClasses(t *testing.T) {
	for _, tc := range []struct {
		kind   targetClass
		values string
	}{
		{internalTarget, "100.64.0.0 100.127.255.255 ::ffff:100.101.99.21 fe80::1%en0 fd34::3 172.21.1.1"},
		{specialTarget, "192.0.2.20 198.51.100.4 203.0.113.16 2001:db8::4 224.0.0.1"},
		{publicTarget, "100.63.255.255 100.128.0.0 2606:4700:4700::1111"},
	} {
		for _, raw := range strings.Fields(tc.values) {
			if got := classifyIP(netip.MustParseAddr(raw)); got != tc.kind {
				t.Errorf("%s got %d", raw, got)
			}
		}
	}
	for _, u := range []string{"https://100.97.12.45/", "https://[::ffff:100.110.4.8]/"} {
		if !isSSRFTarget(u) || VerifySafe931130(u) {
			t.Errorf("inconsistent destination decision: %s", u)
		}
	}
	if isSSRFTarget("https://192.0.2.33/") || VerifySafe931130("https://192.0.2.33/") {
		t.Error("reserved address is inconclusive")
	}
}

func TestRequestPathOwnership(t *testing.T) {
	a := New()
	dual := site
	dual.Engines.Coraza = true
	for _, path := range []string{"/../chart", "/a/.././../chart"} {
		if got := a.Detect(dual, get(path).request(), "", nil); got.RuleID != "sem-lfi" {
			t.Errorf("dual %s: %+v", path, got)
		}
		if got := a.Detect(site, get(path).request(), "", func(id string) bool { return id == "sem-proto-path" }); got.RuleID != "" {
			t.Errorf("exception %s: %+v", path, got)
		}
	}
	if got := a.Detect(dual, get("/docs/../img/a").request(), "", nil); got.RuleID != "" {
		t.Errorf("balanced: %+v", got)
	}
}

func TestRootedPaths(t *testing.T) {
	a := New()
	upload := func(name string) sample {
		t.Helper()
		var b strings.Builder
		m := multipart.NewWriter(&b)
		if _, err := m.CreateFormFile("attachment", name); err != nil {
			t.Fatal(err)
		}
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
		return post("/", m.FormDataContentType(), b.String())
	}
	for _, req := range []sample{upload("../data.csv"), upload("D:\\tmp\\paper.pdf"), upload("/var/images/logo.png"), upload("%2e%2e%2fphoto.jpg"), search("a/.././../image"), form("/", "x\\..\\.\\..\\file")} {
		if got := a.Detect(site, req.request(), "", nil); got.RuleID != "sem-lfi" {
			t.Errorf("%s %s: %+v", req.path, req.body, got)
		}
	}
	for _, req := range []sample{upload("2027/april/image.png"), upload("file..csv"), search("../page..html"), search("/docs/book.pdf"), search("a/../b/../c"), search("https://docs.example.org/chapter/../guide")} {
		if got := a.Detect(site, req.request(), "", nil); got.RuleID != "" {
			t.Errorf("%s: %+v", req.path, got)
		}
	}
}

func TestStructuredEvidencePolicy(t *testing.T) {
	a := New()
	for _, tc := range []struct{ value, id string }{
		{"(SELECT 9+2)", "sem-sqli-subquery"},
		{"https://100.90.5.2/media", "sem-ssrf-internal"},
		{"a/.././../note", "sem-lfi"},
	} {
		req := jsonPost("/", `{"secret":"`+tc.value+`"}`)
		c := New().Config()
		c.Mode = "observe"
		if err := a.Reload(c); err != nil {
			t.Fatal(err)
		}
		if v := a.Detect(site, req.request(), "", nil); v.RuleID != tc.id || v.Action != "observe" || v.MatchedPayload != "[redacted]" {
			t.Errorf("observe %+v", v)
		}
		if v := a.Detect(site, req.request(), "", func(id string) bool { return id == tc.id }); v.RuleID != "" {
			t.Errorf("exception %+v", v)
		}
		c.Threshold = 95
		if err := a.Reload(c); err != nil {
			t.Fatal(err)
		}
		if v := a.Detect(site, req.request(), "", nil); v.RuleID != "" {
			t.Errorf("threshold %+v", v)
		}
	}
}
