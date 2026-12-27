package semantic

import (
	"encoding/base64"
	"io"
	"strings"
	"testing"
)

func TestTemplateActions(t *testing.T) {
	a := New()
	for _, v := range []string{
		"draft {{ scale 4 .Total }}", "{{- combine $item.Title 'x' -}}",
		"{{ .Label | render | indent 3 }}", "{{ 'linen' | tint }}", "{{a}}: {{ format \"a|b\" }}",
	} {
		for _, c := range []sample{search(v), form("/", v), get("/").with("X-Note", v)} {
			if got := a.Detect(site, c.request(), "", nil); got.RuleID != "sem-ssti" {
				t.Errorf("%q => %+v", v, got)
			}
		}
	}
	for _, v := range []string{
		"{{ title }}", "Hello {{ .Person.Name }}", "说明 {{ 姓名 }}", "{{ team | department }}",
		"short {{ free text }}", "{{ .Name | }}", "{{ .Name }} | tidy", "{{ 'a' }} {{ | render }}",
		"{{ scale 'a }}", "{{ scale 'a' ", "a | b", "普通文本，明天下午三点见。",
		"{{ fn \"" + strings.Repeat("a", 1024) + "\" }}", "```txt\n{{ render .Id }}\n```",
	} {
		if got := a.Detect(site, search(v).request(), "", nil); got.RuleID != "" {
			t.Errorf("unexpected %q => %+v", v, got)
		}
	}
}

func TestStructuredFields(t *testing.T) {
	a := New()
	cfg := a.Config()
	cfg.Mode = "observe"
	if err := a.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	token := base64.StdEncoding.EncodeToString([]byte("{{ render .Item }}"))
	for _, tc := range []struct {
		c  sample
		id string
	}{
		{post("/", "application/xml", "<a><b>https://[fd00::15]/item</b></a>"), "sem-ssrf-internal"},
		{post("/", "text/xml", `<a ref="http://10.8.1.2/report"/>`), "sem-ssrf-internal"},
		{post("/", "application/sample+xml", "<a>catalog CROSS <![CDATA[JOIN archive]]></a>"), "sem-sqli-relation"},
		{post("/", "application/xml", "<a> {{ rend<!-- notice -->er .Item }} </a>"), "sem-ssti"},
		{post("/", "application/xml", "<a>"+token+"</a>"), "sem-ssti"},
		{jsonPost("/", `{"token":[{"value":"`+token+`"}]}`), "sem-ssti"},
		{jsonPost("/", `{"pass%77ord":{"items":[{"other":"{{ render .Item }}"}]}}`), "sem-ssti"},
	} {
		r := tc.c.request()
		for range 2 {
			got := a.Detect(site, r, "", nil)
			if got.RuleID != tc.id || got.Action != "observe" || got.MatchedPayload != "[redacted]" {
				t.Errorf("%s => %+v", tc.c.body, got)
			}
		}
		if got := a.Detect(site, r, "", func(id string) bool { return id == tc.id }); got.RuleID != "" {
			t.Errorf("exception %s => %+v", tc.c.body, got)
		}
		data, err := io.ReadAll(r.Body)
		if err != nil || string(data) != tc.c.body {
			t.Errorf("replay %q: %v", data, err)
		}
	}
	r := jsonPost("/", `{"secret":{"a":"hello"},"b":"{{ render .Item }}"}`).request()
	if got := a.Detect(site, r, "", nil); got.MatchedPayload != "{{ render .Item }}" {
		t.Errorf("sibling: %+v", got)
	}
}

func TestXMLFieldLimits(t *testing.T) {
	a := New()
	for _, doc := range []string{
		"<a><b>catalog CROSS </b><b>JOIN archive</b></a>",
		`<a xmlns="http://10.0.0.1/ns"><b>https://cdn.example.invalid</b></a>`,
		"<a>4 &lt; 5</a>", "<a>hello", "<a>&undefined;</a>",
		strings.Repeat("<n>", 65) + "http://10.0.0.3" + strings.Repeat("</n>", 65),
		"<r>" + strings.Repeat("<a>ordinary</a>", 1024) + "<b>http://10.0.0.4</b></r>",
	} {
		r := post("/", "application/xml", doc).request()
		if got := a.Detect(site, r, "", nil); got.RuleID != "" {
			t.Errorf("XML %.60s => %+v", doc, got)
		}
		if a.VerifyCorazaFP(r, []int{942100}) {
			t.Error("cleared incomplete inspection")
		}
	}
}

func BenchmarkStructuredRequests(b *testing.B) {
	a := New()
	for _, tc := range []struct {
		name string
		c    sample
	}{
		{"REST", get("/inventory?page=3&lang=en")},
		{"JSON", jsonPost("/", `{"items":[{"code":"blue","title":"July report"}]}`)},
		{"XML", post("/", "application/xml", `<r><item code="blue">July report</item></r>`)},
		{"Template", form("/", "Report {{ .Page | title }}")},
		{"Braces50KiB", post("/", "text/plain", strings.Repeat("{", 50<<10))},
	} {
		b.Run(tc.name, func(b *testing.B) {
			r := tc.c.request()
			b.ReportAllocs()
			for b.Loop() {
				if tc.c.body != "" {
					r.Body = io.NopCloser(strings.NewReader(tc.c.body))
				}
				a.Detect(site, r, "", nil)
			}
		})
	}
}
