//go:build cvecheck

package main

import (
	"encoding/json"
	"encoding/xml"
	"net/url"
	"testing"
)

// TestDecemberSixthSQL pairs inert expression text with ordinary input for the
// same fictional field. The identifiers only link the scenarios to categories.
func TestDecemberSixthSQL(t *testing.T) {
	encode := func(key, value string) string {
		return url.Values{key: {value}}.Encode()
	}
	query := func(path, key, value string) sample {
		return get(path + "?" + encode(key, value))
	}
	urlForm := func(path, key, value string) sample {
		return post(path, "application/x-www-form-urlencoded", encode(key, value))
	}
	jsonField := func(path, key, value string) sample {
		t.Helper()
		body, err := json.Marshal(map[string]string{key: value})
		if err != nil {
			t.Fatal(err)
		}
		return jsonPost(path, string(body))
	}
	xmlField := func(path, key, value string) sample {
		t.Helper()
		field, err := xml.Marshal(struct {
			XMLName xml.Name
			Value   string `xml:",chardata"`
		}{xml.Name{Local: key}, value})
		if err != nil {
			t.Fatal(err)
		}
		return post(path, "application/xml", "<draft>"+string(field)+"</draft>")
	}

	pairs := []decemberPair{
		{
			label:   "CVE-2026-158821/form/parcel-line",
			signal:  urlForm("/mock/signup/parcel", "line", "COALESCE(cedar_suite, cedar_floor)"),
			control: urlForm("/mock/signup/parcel", "line", "Suite 3 (Cedar Floor), 27 Birch Walk"),
		},
		{
			label:   "CVE-2026-158821/xml/mailing-label",
			signal:  xmlField("/mock/signup/post", "mailing", "TRIM(pine_road) || UPPER(pine_town)"),
			control: xmlField("/mock/signup/post", "mailing", "8 Upper Pine Road, Ash & Elm House"),
		},
		{
			label:   "CVE-2026-136940/query/name-prefix",
			signal:  query("/mock/roster/people", "match", "LOWER(fern_alias) LIKE 'may%'"),
			control: query("/mock/roster/people", "match", "May (Fern), 100% Club"),
		},
		{
			label:   "CVE-2026-136940/json/team-membership",
			signal:  jsonField("/mock/roster/groups", "teams", "fern_team IN ('moss', 'sage')"),
			control: jsonField("/mock/roster/groups", "teams", "Moss, Sage (IN)"),
		},
		{
			label:   "CVE-2026-157271/query/caption-order",
			signal:  query("/mock/cards/order", "sequence", "LENGTH(card_caption) DESC, card_no ASC"),
			control: query("/mock/cards/order", "sequence", "caption-length:desc,card-no:asc"),
		},
		{
			label:   "CVE-2026-157271/form/band-priority",
			signal:  urlForm("/mock/cards/bands", "priority", "CASE card_band WHEN 'indigo' THEN 1 ELSE 2 END"),
			control: urlForm("/mock/cards/bands", "priority", "band:indigo-first,then:label"),
		},
		{
			label:   "CVE-2026-16031/xml/title-excerpt",
			signal:  xmlField("/mock/atlas/titles", "title", "SUBSTRING(sheet_title FROM 2 FOR 4)"),
			control: xmlField("/mock/atlas/titles", "title", "From Dawn for Four (Sheet 2)"),
		},
		{
			label:   "CVE-2026-16031/query/topic-position",
			signal:  query("/mock/atlas/topics", "topic", "POSITION('reed' IN sketch_note)"),
			control: query("/mock/atlas/topics", "topic", "Sketches in Reed (2nd edition)"),
		},
		{
			label:   "CVE-2026-33928/json/peak-column",
			signal:  jsonField("/mock/chimes/columns", "columns", "chime_area, MAX(chime_level) AS peak"),
			control: jsonField("/mock/chimes/columns", "columns", "area,level.max"),
		},
		{
			label:   "CVE-2026-33928/xml/count-column",
			signal:  xmlField("/mock/chimes/picker", "column", "COUNT(DISTINCT reed_bell)"),
			control: xmlField("/mock/chimes/picker", "column", "Reed & Bell (distinct count)"),
		},
		{
			label:   "CVE-2026-156907/form/stall-code",
			signal:  urlForm("/mock/fair/stalls", "stall", "CAST(willow_stall AS CHAR)"),
			control: urlForm("/mock/fair/stalls", "stall", "WILLOW-17(C)"),
		},
		{
			label:   "CVE-2026-156907/json/item-number",
			signal:  jsonField("/mock/fair/items", "item", "(bundle_no * 100) + leaf_no"),
			control: jsonField("/mock/fair/items", "item", "BUNDLE-100+09"),
		},
	}
	runDecemberPairs(t, pairs, false)
}
