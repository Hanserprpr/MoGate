//go:build cvecheck

package main

import (
	"net/url"
	"testing"
)

// These are fictional editor inputs. SQL fragments use unbound placeholders
// and never refer to a data source. The identifiers only group scenarios.
func TestDecemberEighthSQL(t *testing.T) {
	query := func(path, key, value string) sample {
		return get(path + "?" + url.Values{key: {value}}.Encode())
	}
	field := func(path, key, value string) sample {
		return post(path, "application/x-www-form-urlencoded", url.Values{key: {value}}.Encode())
	}
	pairs := []decemberPair{
		{
			label:   "CVE-2026-156687/query/commute",
			signal:  query("/drafts/job-search", "area", "distance_km BETWEEN :inner_radius AND :outer_radius"),
			control: query("/drafts/job-search", "area", "Between North Quay and Beacon Park (5-15 km)"),
		},
		{
			label:   "CVE-2026-156687/json/term",
			signal:  jsonPost("/drafts/job-alert", `{"filters":{"area":"Beacon Park","duration":"CASE WHEN weeks < :cutoff THEN :short ELSE :long END"}}`),
			control: jsonPost("/drafts/job-alert", `{"filters":{"area":"Beacon Park","duration":"Short term (< 8 weeks), then extend until end of June"}}`),
		},
		{
			label:   "CVE-2026-159274/form/aliases",
			signal:  field("/specimen/column-preview", "selection", "SELECT :hue AS swatch, :code AS label"),
			control: field("/specimen/column-preview", "selection", "Select hue as swatch and code as label"),
		},
		{
			label:   "CVE-2026-159274/xml/stack",
			signal:  post("/specimen/layout", "application/xml", `<preview><source>SELECT :first AS marker UNION ALL SELECT :last</source></preview>`),
			control: post("/specimen/layout", "application/xml", `<preview><source>Select all markers from the first and last drafts (union)</source></preview>`),
		},
		{
			label:   "CVE-2026-155143/header/reading",
			signal:  get("/gallery/range?hours=6").with("X-Chart-Attribute", "COALESCE(:primary, :secondary) AS reading"),
			control: get("/gallery/range?hours=6").with("X-Chart-Attribute", "Reading (primary, secondary) [kW]"),
		},
		{
			label:   "CVE-2026-155143/query/rank",
			signal:  query("/gallery/weekly", "metric", "DENSE_RANK() OVER (ORDER BY :reading DESC)"),
			control: query("/gallery/weekly", "metric", "Peak load over time (order by reading, descending)"),
		},
		{
			label:   "CVE-2026-131888/json/age",
			signal:  jsonPost("/review/finding-board", `{"chips":[{"value":"risk_band IN (:high, :review) AND age_days > :threshold"}]}`),
			control: jsonPost("/review/finding-board", `{"chips":[{"value":"High risk and in review (age > 30 days)"}]}`),
		},
		{
			label:   "CVE-2026-131888/form/category",
			signal:  field("/review/saved-filter", "criterion", "severity IS NOT NULL AND category LIKE :prefix"),
			control: field("/review/saved-filter", "criterion", "Severity is not set and category looks like 'build'"),
		},
		{
			label:   "CVE-2026-16795/query/seat",
			signal:  query("/workshop/quiz-roster", "participant", "candidate_no = :seat OR candidate_no = :alternate"),
			control: query("/workshop/quiz-roster", "participant", "Candidate no. 0081 or 0087 (alternate)"),
		},
		{
			label:   "CVE-2026-16795/json/guest",
			signal:  jsonPost("/workshop/quiz-card", `{"attempt":2,"student":"COALESCE(NULLIF(:seat, :absent), :guest)"}`),
			control: jsonPost("/workshop/quiz-card", `{"attempt":2,"student":"O'Neil, Alex (guest #0072)"}`),
		},
		{
			label:   "CVE-2026-146604/form/precision",
			signal:  field("/atlas/shop-list", "latitude", "ROUND(CAST(:angle AS DECIMAL(8,5)), :precision)"),
			control: field("/atlas/shop-list", "latitude", "35.67215° N (rounded to 5 decimal places)"),
		},
		{
			label:   "CVE-2026-146604/xml/hemisphere",
			signal:  post("/atlas/nearby-shops", "application/xml", `<origin><latitude>CASE :hemisphere WHEN 'S' THEN -:angle ELSE :angle END</latitude></origin>`),
			control: post("/atlas/nearby-shops", "application/xml", `<origin><latitude>23° 15′ 00″ S (negative when south)</latitude></origin>`),
		},
	}
	runDecemberPairs(t, pairs, false)
}
