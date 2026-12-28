//go:build cvecheck

package main

import (
	"net/url"
	"testing"
)

// These pairs model input contexts only. All arithmetic uses constants and
// none of the fixtures require a template renderer or spreadsheet application.
func TestDecemberSixthTemplate(t *testing.T) {
	const urlEncoded = "application/x-www-form-urlencoded"
	badge := func(title string) sample {
		return post("/craft-fair/badges/proof", urlEncoded, url.Values{
			"title": {title}, "size": {"small"},
		}.Encode())
	}
	workbook := func(note string) sample {
		const boundary = "paper-fold-42"
		return post("/paper-club/workbooks/draft", "multipart/form-data; boundary="+boundary,
			"--"+boundary+"\r\n"+
				"Content-Disposition: form-data; name=\"note\"\r\n\r\n"+
				note+"\r\n--"+boundary+"--\r\n")
	}
	legend := func(pattern string) sample {
		return get("/quilt-planner/settings/legend?pattern=" + url.QueryEscape(pattern))
	}
	heading := func(name string) sample {
		return post("/orchard/ledger/columns", urlEncoded, url.Values{
			"display_name": {name}, "kind": {"number"},
		}.Encode())
	}

	pairs := []decemberPair{
		{
			label:   "CVE-2026-155036/json/card-caption",
			signal:  jsonPost("/letterpress/cards/preview", `{"cards":[{"caption":"Copies {{ (12 + 6) * 2 }}"}]}`),
			control: jsonPost("/letterpress/cards/preview", `{"cards":[{"caption":"Copies {{ quantity }}"}]}`),
		},
		{
			label:   "CVE-2026-155036/xml/price-tag",
			signal:  post("/market-studio/tags/proof", "application/xml", `<batch><tag><line>Sale ${45 - 8}</line></tag></batch>`),
			control: post("/market-studio/tags/proof", "application/xml", `<batch><tag><line>Sale $37 (45 - 8)</line></tag></batch>`),
		},
		{
			label:   "CVE-2026-148970/form/badge-title",
			signal:  badge("Table #{3 * 9}"),
			control: badge("Table #27 (3 * 9)"),
		},
		{
			label:   "CVE-2026-148970/multipart/workbook-note",
			signal:  workbook("Practice: {{ 84 / (9 - 2) }}"),
			control: workbook("Practice: { 84 / (9 - 2) }"),
		},
		{
			label:   "CVE-2026-144578/query/legend-format",
			signal:  legend("Block ${(16 + 8) / 3} of ${count}"),
			control: legend("Block ${index} of ${count}"),
		},
		{
			label:   "CVE-2026-144578/json/clock-format",
			signal:  jsonPost("/recital/board/settings", `{"format":{"footer":"Break: {{ 2 * 15 }} min"}}`),
			control: jsonPost("/recital/board/settings", `{"format":{"footer":"Break: {0:00} min"}}`),
		},
		{
			label:   "CVE-2026-77330/header/crew-count",
			signal:  get("/stagebook/entries").with("X-Crew-Note", "=14+28"),
			control: get("/stagebook/entries").with("X-Crew-Note", "14+28=42"),
		},
		{
			label:   "CVE-2026-77330/header/temperature",
			signal:  get("/kiln-journal/records").with("X-Heat-Change", "+18*2"),
			control: get("/kiln-journal/records").with("X-Heat-Change", "+18.2 C"),
		},
		{
			label:   "CVE-2026-145623/json/metric-key",
			signal:  jsonPost("/weaving/records/custom", `{"metrics":{"=(7+5)*2":24}}`),
			control: jsonPost("/weaving/records/custom", `{"metrics":{"(7+5)*2":24}}`),
		},
		{
			label:   "CVE-2026-145623/form/column-heading",
			signal:  heading("-25+4"),
			control: heading("-25 to -21 C"),
		},
	}
	runDecemberPairs(t, pairs, false)
}
