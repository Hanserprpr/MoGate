//go:build cvecheck

package main

import (
	"net/url"
	"testing"
)

// These are fictional input pairs. The IDs identify scenario categories only.
// All expressions use literals or locally defined values and stay in request data.
func TestDecemberSeventhSQL(t *testing.T) {
	swatch := func(v string) sample {
		return get("/paper/tags?swatch=" + url.QueryEscape(v))
	}
	shade := func(v string) sample {
		return get("/paper/labels?shade=" + url.QueryEscape(v))
	}
	party := func(v string) sample {
		return post("/studio/bookings/new", "application/x-www-form-urlencoded", "party="+url.QueryEscape(v))
	}
	slot := func(v string) sample {
		return jsonPost("/studio/reservations/new", `{"visit":{"slot":"`+v+`"}}`)
	}
	quantity := func(v string) sample {
		return post("/stock/find", "application/xml", "<inventory><quantity>"+v+"</quantity></inventory>")
	}
	bin := func(v string) sample {
		return jsonPost("/stock/lookup", `{"filters":[{"bin":"`+v+`"}]}`)
	}
	sequence := func(v string) sample {
		return get("/folios/list").with("X-Folio-Sequence", v)
	}
	rank := func(v string) sample {
		return get("/folios/browse?rank=" + url.QueryEscape(v))
	}
	issued := func(v string) sample {
		return post("/ledger/invoices", "application/x-www-form-urlencoded", "issued="+url.QueryEscape(v))
	}
	period := func(v string) sample {
		return post("/ledger/filter", "application/xml", "<invoices><period>"+v+"</period></invoices>")
	}
	caption := func(v string) sample {
		return jsonPost("/drafts/accessibility", `{"figure":{"caption":"`+v+`"}}`)
	}
	paragraph := func(v string) sample {
		return post("/drafts/readability", "multipart/form-data; boundary=folio7",
			"--folio7\r\nContent-Disposition: form-data; name=\"paragraph\"\r\n\r\n"+v+"\r\n--folio7--\r\n")
	}

	pairs := []decemberPair{
		{
			label:   "CVE-2026-160552/query/swatch",
			signal:  swatch("(SELECT 6 + 4 AS swatch)"),
			control: swatch("Select 6 + 4 swatches for the cover"),
		},
		{
			label:   "CVE-2026-160552/query/shade",
			signal:  shade("CASE 2 WHEN 1 THEN 'mint' ELSE 'plum' END"),
			control: shade("Case 2: mint when matte, plum when glossy"),
		},
		{
			label:   "CVE-2026-156336/form/party",
			signal:  party("COALESCE(NULLIF(4, 4), 2)"),
			control: party("2 adults, 2 children (ages 4, 4)"),
		},
		{
			label:   "CVE-2026-156336/json/slot",
			signal:  slot("(SELECT TIME '14:30:00' AS arrival)"),
			control: slot("Select 14:30 as arrival, 16:00 as departure"),
		},
		{
			label:   "CVE-2026-131898/xml/quantity",
			signal:  quantity("CASE WHEN 8 BETWEEN 3 AND 12 THEN 'small' ELSE 'large' END"),
			control: quantity("Between 3 and 12 small cartons (8 preferred)"),
		},
		{
			label:   "CVE-2026-131898/json/bin",
			signal:  bin("(SELECT MAX(n) FROM (VALUES (4), (7)) AS bins(n))"),
			control: bin("Select a maximum of 7 items from bins (4) and (7)"),
		},
		{
			label:   "CVE-2026-146752/header/sequence",
			signal:  sequence("CASE WHEN 5 > 2 THEN 1 ELSE 2 END DESC"),
			control: sequence("volume DESC, edition ASC"),
		},
		{
			label:   "CVE-2026-146752/query/rank",
			signal:  rank("ORDER BY (SELECT 5 % 2) ASC"),
			control: rank("Order by size (5 cm increments), ascending"),
		},
		{
			label:   "CVE-2026-136369/form/issued",
			signal:  issued("CAST('2026-03-14' AS DATE)"),
			control: issued("2026-03-14"),
		},
		{
			label:   "CVE-2026-136369/xml/period",
			signal:  period("EXTRACT(YEAR FROM DATE '2026-06-01')"),
			control: period("Year from 2026-06-01 to 2027-05-31"),
		},
		{
			label:   "CVE-2026-115527/json/caption",
			signal:  caption("(SELECT 'alt' AS caption WHERE 2 < 3)"),
			control: caption("Chart showing why 2 < 3. Select 'alt' to edit the caption."),
		},
		{
			label:   "CVE-2026-115527/multipart/paragraph",
			signal:  paragraph("(SELECT LOWER('SKY') AS label)"),
			control: paragraph("In the tutorial, SELECT LOWER('SKY') AS label illustrates lowercase conversion."),
		},
	}
	runDecemberPairs(t, pairs, false)
}
