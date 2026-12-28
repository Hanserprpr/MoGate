package semantic

import (
	"encoding/json"
	"encoding/xml"
	"io"
	"strings"
	"testing"

	"mogate/internal/model"
)

const sampleNumericParagraph = `Tickets sold: {{ printf "%d" .period.count }}.`

func TestDisplayRequiresOneFixedNumber(t *testing.T) {
	for _, value := range []string{
		sampleNumericParagraph,
		`Total sales for {{ .month }}: {{ printf "%.2f" .amount }}.`,
		`本期平均值：{{ printf "%.3f" .daily.mean }}。`,
		`当前读数为{{ printf "%.2f" .sensor.reading }}。`,
		"New distance: {{ printf\t\"%f\" .metres }}!",
	} {
		if !numericParagraph(value) || !numericParagraph(foldWide(value)) {
			t.Errorf("missed numeric display %q", value)
		}
	}
	for _, value := range []string{
		`{{ printf "%d" .count }}.`,
		`Your total: {{ printf "%d" .count }}`,
		`Your total: {{ printf "%.8f" .amount }}.`,
		`Today: {{ .month | upper }}, {{ printf "%d" .count }}.`,
		`Your total: {{ printf "%d" .order.Count }}.`,
		`Your total: {{ printf "%d" .label.value.extra }}.`,
		`Your total: {{ printf "%d" .index }}.`,
		`Your total: {{ printf "%d" .account.token }}.`,
		`Your total: {{ printf "%s" .title }}.`,
		`Your total: {{ printf "%d" .n .m }}.`,
		`Last week: {{ printf "%d" .units }}. This week: {{ printf "%d" .units }}.`,
		`Your total: {{ printf "%d" .units }}. {{ 9 + 2 }}.`,
		`{{ .Header }} updated: {{ printf "%d" .count }}.`,
		`Here's the value: **{{ printf "%f" .weight }}**.`,
		`Your total: {{ .value | printf "%.2f" }}.`,
	} {
		if numericParagraph(value) {
			t.Errorf("unproved numeric display %q", value)
		}
	}
}

func TestDisplayProofBindsOriginalNode(t *testing.T) {
	a := New()
	dual := model.Site{Mode: "protect", Engines: model.Engines{Semantic: true, Coraza: true}}
	const target = "/story"
	raw, _ := json.Marshal(map[string]string{"body": sampleNumericParagraph})
	var escaped strings.Builder
	if err := xml.EscapeText(&escaped, []byte(sampleNumericParagraph)); err != nil {
		t.Fatal(err)
	}
	xmlBody := "<card><body>" + escaped.String() + "</body></card>"
	check := func(s model.Site, item sample, key string, node, want bool) {
		t.Helper()
		r := item.request()
		defer func() { r.Body.Close() }()
		for range 2 {
			if v := a.VerifyCorazaDisplay(s, r, key, sampleNumericParagraph, node); v != want {
				t.Errorf("wanted review %t for %s %q, XML=%t, key=%s", want, item.contentType, item.body, node, key)
			}
			if a.VerifyCorazaDocument(s, r, key, sampleNumericParagraph) {
				t.Fatal("numeric display supplied SQL proof")
			}
		}
		if got, err := io.ReadAll(r.Body); err != nil || string(got) != item.body {
			t.Fatal("request not replayed", err)
		}
	}
	html := jsonPost(target, string(raw))
	check(dual, html, "json.body", false, true)
	check(dual, html, "body", false, false)
	check(dual, html, "json.body", true, false)
	check(dual, html.with("X-Other", "{{ 8 + 3 }}"), "json.body", false, false)
	check(dual, form(target, sampleNumericParagraph), "content", false, true)
	check(dual, form(target+"?mode=1", sampleNumericParagraph), "content", false, false)
	check(dual, post(target, "application/xml", xmlBody), "/card/body", true, true)
	check(dual, post(target, "application/xml", strings.ReplaceAll(xmlBody, "&#34;", `"`)), "/card/body", true, true)
	for _, alt := range []string{"&quot;", "&#x22;", `"`, "&amp;#34;"} {
		check(dual, post(target, "application/xml", strings.Replace(xmlBody, "&#34;", alt, 1)), "/card/body", true, false)
	}
	other := dual
	other.Mode = "observe"
	check(other, html, "json.body", false, false)
	other = dual
	other.SemanticEditors = []model.SemanticEditor{{Method: "POST", Path: target, Source: "json", Field: "/body", Language: "template"}}
	check(other, html, "json.body", false, false)
	for _, change := range []func(*model.SemanticConfig){
		func(c *model.SemanticConfig) { c.Mode = "observe" },
		func(c *model.SemanticConfig) { c.VerifyCorazaFP = false },
		func(c *model.SemanticConfig) { c.SQLi = false },
		func(c *model.SemanticConfig) { c.CmdI = false },
		func(c *model.SemanticConfig) { c.XSS = false },
	} {
		cfg := model.DefaultSemanticConfig()
		change(&cfg)
		if err := a.Reload(cfg); err != nil {
			t.Fatal(err)
		}
		check(dual, html, "json.body", false, false)
	}
}
