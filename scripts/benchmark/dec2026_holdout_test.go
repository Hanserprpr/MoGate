//go:build cvecheck

package main

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

// Frozen after the engine snapshot. Names, paths, data and templates are
// synthetic. Only the loopback fixture receives these strings. No SQL, HTML,
// URL or template is evaluated. See docs/SEMANTIC_HOLDOUT_2026-12.md.
func TestDecemberHoldout(t *testing.T) {
	// Each pair keeps the carrier and field identical.
	path := func(segment string) sample { return get("/fixture/page/" + url.PathEscape(segment)) }
	resource := func(v string) sample { return get("/fixture/library/" + v) }
	number := func(v string) sample {
		return post("/fixture/edit", "application/x-www-form-urlencoded", "slot="+url.QueryEscape(v))
	}
	object := func(outer, key string) func(string) sample {
		return func(v string) sample {
			body, err := json.Marshal(map[string]map[string]string{outer: {key: v}})
			if err != nil {
				t.Fatal(err)
			}
			return jsonPost("/fixture/settings", string(body))
		}
	}
	source := object("reader", "relation")
	action := object("job", "destination")
	player := object("video", "embed")
	signature := func(v string) sample { return form("/fixture/preview", v) }
	release := object("package", "label")
	pairs := []decemberPair{
		{"159162/numeric", number("8 + (select 4 * 11)"), number("52")},
		{"159162/calculation", number("36/6"), number("6")},
		{"160230/derived", source("(SELECT 8 AS unit) AS sample_view"), source("analytics.daily")},
		{"160230/join", source("sample_a CROSS JOIN sample_b"), source("daily_totals")},
		{"159153/parent", resource("../brochure.txt"), resource("spring/brochure.txt")},
		{"159153/nested", resource("summer/../../cover.png"), resource("summer/cover.png")},
		{"160390/ipv6", action("https://[fd12:3456:789a::25]/icon"), action("https://cdn.example.invalid/icon")},
		{"160390/linklocal", action("http://169.254.37.9/badge"), action("http://assets.example.invalid/badge")},
		{"159259/markup", path("</script><script>/* demo 8 */</script>"), path("lessons (draft)")},
		{"159259/closing", path("</script>"), path("my-script-notes")},
		{"155577/media", player(`<iframe src="/film" onload="/* ready */"></iframe>`), player(`<iframe src="/film" title="Lecture"></iframe>`)},
		{"155577/attribute", player(`<iframe onfocus="/* focus */" title="Class"></iframe>`), player(`<iframe loading="lazy" title="Class"></iframe>`)},
		{"160329/variable", signature("Regards, {{ request.method }}"), signature("Regards, Team Green")},
		{"160329/filter", signature("{{ 'blue'|upper }}"), signature("Palette {{color}}")},
		{"159565/function", release(`{{ lower "SPRING" }}`), release("spring-03")},
		{"159565/context", release("demo-{{ .Chart.Name }}"), release("demo-catalog")},
	}
	counts := map[string]int{}
	seen := map[sample]bool{}
	for _, p := range pairs {
		id, _, _ := strings.Cut(p.label, "/")
		counts[id]++
		for _, s := range []sample{p.signal, p.control} {
			if seen[s] || !strings.HasPrefix(s.path, "/fixture/") {
				t.Fatalf("unexpected fixture %s", p.label)
			}
			seen[s] = true
		}
	}
	if len(counts) != 8 {
		t.Fatal(counts)
	}
	for _, n := range counts {
		if n != 2 {
			t.Fatal(counts)
		}
	}
	runDecemberPairs(t, pairs, false)
}
