//go:build cvecheck

package main

import (
	"net/url"
	"testing"
)

// The identifiers group synthetic input shapes by advisory. All markup is
// passive, all destinations are reserved examples, and no input is resolved.
func TestDecemberEighthWeb(t *testing.T) {
	query := func(path, field, value string) sample {
		return get(path + "?" + field + "=" + url.QueryEscape(value))
	}
	encoded := func(path, field, value string) sample {
		return post(path, "application/x-www-form-urlencoded", field+"="+url.QueryEscape(value))
	}
	part := func(path, field, value string) sample {
		const boundary = "archive-text-8"
		body := "--" + boundary + "\r\nContent-Disposition: form-data; name=\"" + field +
			"\"\r\n\r\n" + value + "\r\n--" + boundary + "--\r\n"
		return post(path, "multipart/form-data; boundary="+boundary, body)
	}

	pairs := []decemberPair{
		{
			label:   "CVE-2026-149437/query/month-caption",
			signal:  query("/almanac/grid", "column", `month" title="June`),
			control: query("/almanac/grid", "column", `month title "June"`),
		},
		{
			label:   "CVE-2026-149437/json/weekday-label",
			signal:  jsonPost("/almanac/layout", `{"slot":"week' aria-label='Friday"}`),
			control: jsonPost("/almanac/layout", `{"slot":"Friday's 'week' label"}`),
		},
		{
			label:   "CVE-2026-133398/form/term-highlight",
			signal:  encoded("/lexicon/find", "term", `<mark lang="el">μέρα</mark>`),
			control: encoded("/lexicon/find", "term", `&lt;mark lang="el"&gt;μέρα&lt;/mark&gt;`),
		},
		{
			label:   "CVE-2026-133398/multipart/translation-note",
			signal:  part("/lexicon/lookup", "phrase", "雨</span><em>rain</em><span>天"),
			control: part("/lexicon/lookup", "phrase", "雨 <rain> / 天 <sky>"),
		},
		{
			label:   "CVE-2026-159568/json/badge-state",
			signal:  jsonPost("/stamp/render", `{"state":"Ready <sup>new</sup>"}`),
			control: jsonPost("/stamp/render", `{"state":"Ready (new, <5 min)"}`),
		},
		{
			label:   "CVE-2026-159568/query/release-text",
			signal:  query("/stamp/preview", "version", "<s>2.3</s> 2.4"),
			control: query("/stamp/preview", "version", "2.3 < 2.4"),
		},
		{
			label:   "CVE-2026-152972/query/library-sibling",
			signal:  query("/gallery/choose", "entry", "../../postcards/dawn"),
			control: query("/gallery/choose", "entry", "./postcards/dawn"),
		},
		{
			label:   "CVE-2026-152972/form/library-tree",
			signal:  encoded("/gallery/pick", "item", `prints\..\..\..\mosaic\blue`),
			control: encoded("/gallery/pick", "item", `prints\mosaic\blue`),
		},
		{
			label:   "CVE-2026-160146/multipart/layout-breadcrumb",
			signal:  part("/studio/layout", "design", "drafts/../../../ribbon/autumn"),
			control: part("/studio/layout", "design", "drafts/../ribbon/autumn"),
		},
		{
			label:   "CVE-2026-160146/json/theme-choice",
			signal:  jsonPost("/studio/select", `{"theme":"..\\..\\pastels\\dusk"}`),
			control: jsonPost("/studio/select", `{"theme":".\\pastels\\dusk"}`),
		},
		{
			label:   "CVE-2026-159335/header/asset-destination",
			signal:  get("/swatches/relay").with("X-Swatch-Target", "https://[2001:db8::17]:9443/blue"),
			control: get("/swatches/relay").with("X-Swatch-Target", "https://palette.example:9443/blue"),
		},
		{
			label:   "CVE-2026-159335/header/album-destination",
			signal:  get("/albums/import").with("X-Album-Destination", "https://192.0.2.54/collection"),
			control: get("/albums/import").with("X-Album-Destination", "https://albums.example/collection/192.0.2.54"),
		},
		{
			label:   "CVE-2026-157315/json/reference-authority",
			signal:  jsonPost("/shelf/citation", `{"link":"https://catalog.example@198.51.100.27/leaf"}`),
			control: jsonPost("/shelf/citation", `{"link":"https://catalog.example/@198.51.100.27/leaf"}`),
		},
		{
			label:   "CVE-2026-157315/form/relative-catalog",
			signal:  encoded("/shelf/metadata", "source", "//[2001:db8::42]/index"),
			control: encoded("/shelf/metadata", "source", "/catalog/[2001:db8::42]/index"),
		},
		{
			label:   "CVE-2026-156619/xml/local-name",
			signal:  post("/paper/convert", "application/xml", `<!DOCTYPE note [<!ENTITY season "Spring">]><note>&season; &amp; Summer</note>`),
			control: post("/paper/convert", "application/xml", `<note>Spring &amp; Summer</note>`),
		},
		{
			label:   "CVE-2026-156619/xml/default-attribute",
			signal:  post("/paper/typeset", "text/xml", `<!DOCTYPE card [<!ELEMENT card (#PCDATA)><!ATTLIST card mood CDATA "calm">]><card>Blue</card>`),
			control: post("/paper/typeset", "text/xml", `<card mood="calm"><![CDATA[Blue]]></card>`),
		},
		{
			label:   "CVE-2026-77613/ndjson/repeated-measure",
			signal:  post("/charts/data", "application/x-ndjson", `{"quarter":1,"amount":39}`+"\n"+`{"quarter":2,"amount":41,"amount":42}`+"\n"),
			control: post("/charts/data", "application/x-ndjson", `{"quarter":1,"amount":39}`+"\n"+`{"quarter":2,"estimate":41,"amount":42}`+"\n"),
		},
		{
			label:   "CVE-2026-77613/multipart/row-type",
			signal:  part("/charts/paste", "rows", `{"series":"East","value":8}`+"\n"+`{"series":"West","style":{"$type":"swatch","name":"Rain"},"value":5}`),
			control: part("/charts/paste", "rows", `{"series":"East","value":8}`+"\n"+`{"series":"West","style":{"type":"swatch","name":"Rain"},"value":5}`),
		},
	}
	runDecemberPairs(t, pairs, false)
}
