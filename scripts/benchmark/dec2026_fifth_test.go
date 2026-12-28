//go:build cvecheck

package main

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

// These pairs model input classes only. The fixture server neither evaluates
// expressions nor opens files, follows links, or fetches the submitted URLs.
func TestDecemberFifthHoldout(t *testing.T) {
	const root = "/fixture/fifth/"
	const formType = "application/x-www-form-urlencoded"

	// The two sides share a builder so the surrounding document, including
	// neighboring fields, stays identical. Only the marked slot changes.
	type builder func(string) sample
	fields := func(key, value, neighbor, fixed string) string {
		return url.Values{key: {value}, neighbor: {fixed}}.Encode()
	}
	query := func(route, key, neighbor, fixed string) builder {
		return func(v string) sample {
			return get(root + route + "?" + fields(key, v, neighbor, fixed))
		}
	}
	formField := func(route, key, neighbor, fixed string) builder {
		return func(v string) sample {
			return post(root+route, formType, fields(key, v, neighbor, fixed))
		}
	}
	jsonSlot := func(route, document string) builder {
		return func(v string) sample {
			return jsonPost(root+route, fmt.Sprintf(document, v))
		}
	}
	xmlSlot := func(route, document string) builder {
		return func(v string) sample {
			return post(root+route, "application/xml", fmt.Sprintf(document, v))
		}
	}

	cases := []struct {
		id, variant string
		build       builder
		risk, clean string
	}{
		// POST field names, with constant values in both representations.
		{"159443", "form-key", func(key string) sample {
			return post(root+"shelves", formType, fields(key, "7", "wing", "west"))
		}, "CASE shelf WHEN 3 THEN 2 ELSE 1 END", "shelf"},
		{"159443", "json-key", jsonSlot("labels", `{"edition":2,"labels":{%q:"blue"}}`),
			"LOWER(title)", "title"},

		// Aggregate sort expressions vs ordinary report ordering.
		{"159138", "query-order", query("report", "sort", "group", "section"),
			"SUM(minutes) DESC, section ASC", "minutes DESC, section ASC"},
		{"159138", "xml-order", xmlSlot("ranking", `<report><group>topic</group><sort>%s</sort></report>`),
			"AVG(pages) + MAX(notes) ASC", "pages ASC"},

		// Numeric filter slots. The adjacent range or unit is fixed.
		{"146963", "form-bound", formField("range", "minimum", "unit", "pages"),
			"18 AND pages < 50", "18"},
		{"146963", "json-filter", jsonSlot("bins", `{"range":{"low":%q,"high":40}}`),
			"9 + (SELECT MIN(quantity) FROM paper_bins)", "9"},

		// Two URL fields with different expression grammars.
		{"145572", "query-heading", query("heading", "title", "locale", "en"),
			"Edition {{ 4 + 6 }}", "Edition {{ number }}"},
		{"145572", "query-subtitle", query("subtitle", "subtitle", "theme", "paper"),
			"Workshop ${2 * (3 + 4)}", "Workshop ${year}"},

		// Spreadsheet cell text and an XML attribute. Only constant arithmetic.
		{"147791", "json-cell", jsonSlot("grid", `{"rows":[{"cells":["Total",%q]}]}`),
			"=SUM(3,8)", "11"},
		{"147791", "xml-cell", xmlSlot("sheet", `<sheet><cell column="B" value="%s"/></sheet>`),
			"=4*(2+3)", "4*(2+3)"},

		// Page copy next to authoring guidance or a literal placeholder.
		{"158271", "form-caption", formField("caption", "copy", "help", "Use {{hours}} for the duration."),
			"Open for {{ (8 - 3) * 4 }} hours", "Open for {{ hours }} hours"},
		{"158271", "xml-banner", xmlSlot("banner", `<page><title>{{title}}</title><banner>%s</banner></page>`),
			"Page {{ 10 / 2 }} of 12", "Page 5 of 12"},

		// Inert rich text markers. No script body or event code.
		{"120682", "form-markup", formField("comment", "body", "format", "html"),
			`<p>Draft</p><script type="text/plain"><!-- note --></script>`, `<p>Draft</p><code><!-- note --></code>`},
		{"120682", "xml-comment", xmlSlot("excerpt", `<post><text><![CDATA[Illustration <!-- %s -->]]></text></post>`),
			`<img onerror="">`, `<img alt="">`},

		// Empty scheme marker and a data URL containing only an HTML comment.
		{"159537", "query-link", query("link", "href", "label", "Index"),
			"javascript:", "https://links.example.invalid/index"},
		{"159537", "xml-link", xmlSlot("footnote", `<note><name>Example</name><href><![CDATA[%s]]></href></note>`),
			"data:text/html,<!--note-->", "https://notes.example.invalid/entry"},

		// Fictional names in two path conventions.
		{"158880", "form-relative", formField("swatch", "file", "palette", "winter"),
			"../paper/swatch.txt", "./paper/swatch.txt"},
		{"158880", "query-relative", query("pattern", "path", "style", "linen"),
			`..\archive\violet.tile`, `.\archive\violet.tile`},

		// Submitted feed locations are data, never network destinations.
		{"158551", "xml-feed", xmlSlot("feed", `<feed><name>Bulletin</name><url>%s</url></feed>`),
			"http://localhost/bulletin.atom", "http://bulletin.example.invalid/bulletin.atom"},
		{"158551", "json-feed", jsonSlot("journal", `{"sources":[{"url":%q,"format":"rss"}]}`),
			"http://[::1]/journal.xml", "http://[2001:db8::8]/journal.xml"},

		// External vs same-site navigation, with an unchanged destination path.
		{"110028", "form-next", formField("next", "next", "view", "summary"),
			"https://studio.example.invalid/welcome", "/welcome"},
		{"110028", "query-return", query("return", "return_to", "lang", "fr"),
			"//cafe.example.invalid/menu", "/menu"},

		// The object and scalar describe the same fictional filename.
		{"149921", "json-equality", jsonSlot("folio", `{"filename":%s,"mode":"preview"}`),
			`{"$eq":"folio.md"}`, `"folio.md"`},
		{"149921", "json-membership", jsonSlot("index", `{"file":{"name":%s,"type":"text"}}`),
			`{"$in":["index.txt"]}`, `"index.txt"`},
	}

	remaining := map[string]int{
		"159443": 2, "159138": 2, "146963": 2, "145572": 2,
		"147791": 2, "158271": 2, "120682": 2, "159537": 2,
		"158880": 2, "158551": 2, "110028": 2, "149921": 2,
	}
	if len(remaining) != 12 || len(cases) != 24 {
		t.Fatal("expected 12 advisories and 24 pairs")
	}
	labels := make(map[string]bool)
	inputs := make(map[string]bool)
	carriers := make(map[string]int)
	pairs := make([]decemberPair, 0, len(cases))
	for _, c := range cases {
		label := "CVE-2026-" + c.id + "/" + c.variant
		if remaining[c.id] <= 0 || c.variant == "" || labels[label] {
			t.Fatalf("unexpected or repeated case %s", label)
		}
		remaining[c.id]--
		labels[label] = true
		a, b := c.build(c.risk), c.build(c.clean)
		left, _, _ := strings.Cut(a.path, "?")
		right, _, _ := strings.Cut(b.path, "?")
		if left != right || !strings.HasPrefix(left, root) || a.method != b.method ||
			a.contentType != b.contentType || a.header != b.header || a.value != b.value {
			t.Fatalf("%s changed the request envelope", label)
		}
		carriers[a.contentType]++
		for _, s := range []sample{a, b} {
			u, err := url.ParseRequestURI(s.path)
			if err != nil || u.Path != left {
				t.Fatalf("%s invalid fixture path", label)
			}
			input := s.body
			if s.contentType == "" {
				if s.method != "GET" || s.body != "" {
					t.Fatalf("%s expected a query only", label)
				}
				input = u.RawQuery
			} else if s.method != "POST" || u.RawQuery != "" {
				t.Fatalf("%s expected a body only", label)
			}
			if input == "" || inputs[input] {
				t.Fatalf("%s empty or duplicate input", label)
			}
			inputs[input] = true
			switch s.contentType {
			case "", formType:
				if values, err := url.ParseQuery(input); err != nil || len(values) != 2 {
					t.Fatalf("%s expected two valid fields", label)
				}
			case "application/json":
				if !json.Valid([]byte(input)) {
					t.Fatalf("%s invalid JSON", label)
				}
			case "application/xml":
				if err := xml.Unmarshal([]byte(input), new(struct{})); err != nil {
					t.Fatalf("%s invalid XML: %v", label, err)
				}
			default:
				t.Fatalf("%s unknown carrier", label)
			}
		}
		pairs = append(pairs, decemberPair{label: label, signal: a, control: b})
	}
	for id, n := range remaining {
		if n != 0 {
			t.Fatalf("CVE-2026-%s missing %d pairs", id, n)
		}
	}
	for _, typ := range []string{"", formType, "application/json", "application/xml"} {
		if carriers[typ] != 6 {
			t.Fatalf("expected six pairs for content type %q, got %d", typ, carriers[typ])
		}
	}
	runDecemberPairs(t, pairs, false)
}
