//go:build cvecheck

package main

import (
	"net/url"
	"testing"
)

func TestDecemberSixthWeb(t *testing.T) {
	// These are inert field-boundary examples. Tags stand for markup in
	// plain text, and the example hosts are data only, never destinations.
	query := func(path, key, value string) sample {
		return get(path + "?" + url.Values{key: {value}}.Encode())
	}
	field := func(path, key, value string) sample {
		return post(path, "application/x-www-form-urlencoded", url.Values{key: {value}}.Encode())
	}
	part := func(path, key, value string) sample {
		const boundary = "SixthWebPalette27"
		body := "--" + boundary + "\r\nContent-Disposition: form-data; name=\"" + key +
			"\"\r\n\r\n" + value + "\r\n--" + boundary + "--\r\n"
		return post(path, "multipart/form-data; boundary="+boundary, body)
	}

	pairs := []decemberPair{
		{
			label:   "CVE-2026-132782/query/column-caption",
			signal:  query("/paper-desk/proof", "gridHint", `narrow <aside>notes</aside>`),
			control: query("/paper-desk/proof", "gridHint", `narrow (notes < 40 mm)`),
		},
		{
			label:   "CVE-2026-132782/json/page-legend",
			signal:  jsonPost("/paper-desk/legend", `{"sheet":{"marginText":"Proof <span data-ink='grey'>B</span>"}}`),
			control: jsonPost("/paper-desk/legend", `{"sheet":{"marginText":"Proof B [ink='grey']"}}`),
		},
		{
			label:   "CVE-2026-144396/form/note-highlight",
			signal:  field("/palette-wall/note", "remarkLine", `I prefer <mark>blue</mark> here.`),
			control: field("/palette-wall/note", "remarkLine", `I prefer **blue** here.`),
		},
		{
			label:   "CVE-2026-144396/xml/note-break",
			signal:  post("/palette-wall/reply", "application/xml", `<card><line>Nice mix!&lt;br/&gt;Try amber.</line></card>`),
			control: post("/palette-wall/reply", "application/xml", `<card><line>Nice mix! Try amber &lt; 20%.</line></card>`),
		},
		{
			label:   "CVE-2026-149925/multipart/article-quote",
			signal:  part("/ink-folio/chapter", "proseBlock", `The editor wrote: <blockquote>Keep the white space.</blockquote>`),
			control: part("/ink-folio/chapter", "proseBlock", `The editor wrote: “Keep the white space.”`),
		},
		{
			label:   "CVE-2026-149925/json/article-section",
			signal:  jsonPost("/ink-folio/draft", `{"paragraphs":["Opening","<section><h3>Pigments</h3>Mix slowly.</section>"]}`),
			control: jsonPost("/ink-folio/draft", `{"paragraphs":["Opening","### Pigments\nMix slowly."]}`),
		},
		{
			label:   "CVE-2026-119063/query/move-parent",
			signal:  query("/tile-tray/shift", "nextSlot", `cool/../../mosaic/teal.swatch`),
			control: query("/tile-tray/shift", "nextSlot", `cool/../mosaic/teal.swatch`),
		},
		{
			label:   "CVE-2026-119063/xml/move-backslash",
			signal:  post("/tile-tray/rehome", "application/xml", `<shift><slot>..\ochre\sun.chip</slot></shift>`),
			control: post("/tile-tray/rehome", "application/xml", `<shift><slot>.\ochre\sun.chip</slot></shift>`),
		},
		{
			label:   "CVE-2026-158711/form/album-pattern",
			signal:  field("/glaze-shelf/grouping", "albumStencil", `../{season}/{tone}/set`),
			control: field("/glaze-shelf/grouping", "albumStencil", `v1..v2/{season}/{tone}/set`),
		},
		{
			label:   "CVE-2026-158711/multipart/collection-pattern",
			signal:  part("/glaze-shelf/folders", "folderSketch", `[year]/../../[hue]-[batch]`),
			control: part("/glaze-shelf/folders", "folderSketch", `[year]/[month]/[hue]-[batch]`),
		},
		{
			label:   "CVE-2026-159276/json/import-host",
			signal:  jsonPost("/swatch-book/reader", `{"sourceCard":{"address":"https://192.0.2.62/tints/sample"}}`),
			control: jsonPost("/swatch-book/reader", `{"sourceCard":{"address":"https://tints.example/tints/sample"}}`),
		},
		{
			label:   "CVE-2026-159276/query/import-ipv6",
			signal:  query("/swatch-book/intake", "catalogueRef", `https://[2001:db8::42]/chips?edition=2&kind=matte`),
			control: query("/swatch-book/intake", "catalogueRef", `https://chips.example/chips?edition=2&kind=matte`),
		},
		{
			label:   "CVE-2026-155354/query/return-authority",
			signal:  query("/canvas-desk/done", "afterProof", `//gallery.example/views/indigo`),
			control: query("/canvas-desk/done", "afterProof", `/gallery.example/views/indigo`),
		},
		{
			label:   "CVE-2026-155354/form/return-absolute",
			signal:  field("/canvas-desk/finish", "nextCard", `https://exhibit.example/prints?tab=ink#blue`),
			control: field("/canvas-desk/finish", "nextCard", `/prints?tab=ink#blue`),
		},
		{
			label:   "CVE-2026-117481/multipart/roster-wildcard",
			signal:  part("/studio-roll/lookup", "artistAlias", `pax*moon`),
			control: part("/studio-roll/lookup", "artistAlias", `pax-moon`),
		},
		{
			label:   "CVE-2026-117481/xml/roster-group",
			signal:  post("/studio-roll/match", "application/xml", `<roster><alias>Noa (guest*)</alias></roster>`),
			control: post("/studio-roll/match", "application/xml", `<roster><alias>Noa (guest)</alias></roster>`),
		},
		// Line breaks belong to the decoded name only. No mail headers,
		// recipients or HTTP header values are supplied by these pairs.
		{
			label:   "CVE-2026-150248/json/title-display-name",
			signal:  jsonPost("/postcard-desk/title", `{"caption":{"displayName":"Kite\r\nPalette"}}`),
			control: jsonPost("/postcard-desk/title", `{"caption":{"displayName":"Kite — Palette"}}`),
		},
		{
			label:   "CVE-2026-150248/form/title-artist-name",
			signal:  field("/postcard-desk/heading", "artistCredit", "Moss\nStudio"),
			control: field("/postcard-desk/heading", "artistCredit", "Moss / Studio"),
		},
	}
	runDecemberPairs(t, pairs, false)
}
