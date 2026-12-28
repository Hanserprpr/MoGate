//go:build cvecheck

package main

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

// Public advisories identify input classes only. These fixed pairs go to
// the loopback recorder. It neither evaluates the strings nor follows URLs.
// No product endpoints, vulnerable applications or credentials are involved.
func TestDecemberFourthHoldout(t *testing.T) {
	const root = "/fixture/fourth/"
	query := func(page, key, value string) sample {
		return get(root + page + "?" + url.Values{key: {value}}.Encode())
	}
	record := func(page string, fields map[string]any) sample {
		data, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return jsonPost(root+page, string(data))
	}
	field := func(page, key string) func(string) sample {
		return func(v string) sample { return record(page, map[string]any{key: v}) }
	}
	filterName := func(k string) sample { return query("columns", k, "north") }
	columnName := func(k string) sample { return record("grid", map[string]any{"columns": map[string]string{k: "east"}}) }
	ranking := field("catalog", "ranking")
	caption := func(s string) sample { return query("caption", "heading", s) }
	message := func(s string) sample { return form(root+"message", s) }
	workflow := func(v string) sample {
		return post(root+"process", "application/xml", "<step><rate>"+v+"</rate></step>")
	}
	assignment := field("workflow", "stage")
	filters := func(k string) sample {
		return record("library", map[string]any{"color": map[string][]string{k: {"blue", "green"}}})
	}
	facet := func(k string) sample { return query("gallery", "tag["+k+"]", "true") }
	to := func(v string) sample { return query("finish", "next", v) }
	back := func(v string) sample { return query("resume", "return_url", v) }
	help := field("tips", "caption")
	tip := func(v string) sample { return form(root+"guide", v) }
	document := func(v string) sample { return query("document", "attachment", v) }
	folder := field("files", "entry")
	xmlDoc := func(v string) sample { return post(root+"calendar", "application/xml", v) }
	archive := field("catalogue", "document")
	image := field("design", "imageUrl")
	feed := func(v string) sample { return form(root+"subscription", v) }
	pairs := []decemberPair{
		{"141176/query-name", filterName("SELECT sector FROM regions"), filterName("sector")},
		{"141176/property-name", columnName("CASE WHEN quota > 12 THEN 8 ELSE 4 END"), columnName("quota_level")},
		{"152407/numeric-predicate", form(root+"count", "24 AND 77 = 77"), form(root+"count", "24")},
		{"152407/conditional", ranking("CASE WHEN 19 > 6 THEN 3 ELSE 2 END"), ranking("3")},
		{"134176/heading", caption("Summary %{16 - 3}"), caption("Summary 16 - 3")},
		{"134176/message", message("note.%{9 * 3}"), message("note.heading")},
		{"135064/workflow", workflow("${units * 2}"), workflow("${units}")},
		{"135064/assignment", assignment("#{13 + 8}"), assignment("#{shipment.stage}")},
		{"149299/structured", filters("$in"), filters("values")},
		{"149299/bracket", facet("$exists"), facet("visible")},
		{"154829/absolute", to("https://outside.example.invalid/panel"), to("/panel")},
		{"154829/authority", back("//reader.example.invalid/week"), back("/week")},
		{"159648/button", help(`<button onclick="/* hint */">Details</button>`), help(`<button type="button">Details</button>`)},
		{"159648/link", tip(`<a href="javascript:/* guide */">Manual</a>`), tip(`<a href="/guide">Manual</a>`)},
		{"159174/relative", document("../archive/season.txt"), document("archive/season.txt")},
		{"159174/parent", folder("reports/../../drafts/outline.pdf"), folder("reports/drafts/outline.pdf")},
		{"19497/parameter", xmlDoc(`<!DOCTYPE calendar [<!ENTITY % dates SYSTEM "urn:sample:dates">]><calendar/>`), xmlDoc(`<!DOCTYPE calendar [<!ENTITY dates "April">]><calendar/>`)},
		{"19497/catalogue", archive(`<!DOCTYPE menu PUBLIC "fixture-catalogue" "urn:sample:menu"><menu/>`), archive(`<!DOCTYPE menu><menu/>`)},
		{"141503/ipv6", image("https://[::1]/badge.svg"), image("https://icons.example.invalid/badge.svg")},
		{"141503/feed", feed("http://192.168.23.7/monthly.xml"), feed("https://news.example.invalid/monthly.xml")},
	}

	seen := map[sample]bool{}
	perID := map[string]int{}
	for _, p := range pairs {
		id, _, _ := strings.Cut(p.label, "/")
		perID[id]++
		a, b := p.signal, p.control
		pathA, _, _ := strings.Cut(a.path, "?")
		pathB, _, _ := strings.Cut(b.path, "?")
		if a.method != b.method || pathA != pathB || !strings.HasPrefix(pathA, root) || a.contentType != b.contentType || a == b || seen[a] || seen[b] {
			t.Fatalf("invalid pair %s", p.label)
		}
		seen[a], seen[b] = true, true
	}
	if len(perID) != 10 {
		t.Fatal("expected ten distinct advisories")
	}
	for id, n := range perID {
		if n != 2 {
			t.Fatalf("%s: expected two pairs", id)
		}
	}
	runDecemberPairs(t, pairs, false)
}
