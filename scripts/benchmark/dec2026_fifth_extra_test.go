//go:build cvecheck

package main

import (
	"encoding/json"
	"net/url"
	"testing"
)

// TestDecemberFifthExtra compares inert category markers with nearby controls.
// The labels identify advisory contexts, not reproductions of product requests.
func TestDecemberFifthExtra(t *testing.T) {
	const root = "/fixture/fifth-extra/"
	type buildSample func(string) sample
	pair := func(label string, build buildSample, signal, control string) decemberPair {
		return decemberPair{label: label, signal: build(signal), control: build(control)}
	}
	xml := func(route, before, after string) buildSample {
		return func(value string) sample {
			return post(root+route, "application/xml", before+value+after)
		}
	}
	field := func(route, key string) buildSample {
		return func(value string) sample {
			return post(root+route, "application/x-www-form-urlencoded", key+"="+url.QueryEscape(value))
		}
	}
	document := func(route, before, after string) buildSample {
		return func(value string) sample {
			encoded, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			return jsonPost(root+route, before+string(encoded)+after)
		}
	}
	// One identifier in the list changes type. The other entries stay fixed.
	list := func(route, before, after string) buildSample {
		return func(entry string) sample {
			return jsonPost(root+route, before+entry+after)
		}
	}

	pairs := []decemberPair{
		pair("CVE-2026-146996/object-value", list("columns", `{"items":["slot_b",`, `,"slot_d"]}`),
			`{"ref":"CASE slot_c WHEN 2 THEN 4 ELSE 6 END"}`, `"slot_c"`),
		pair("CVE-2026-146996/object-key", list("layout", `{"view":{"keys":[`, `,"shelf_y"]}}`),
			`{"MIN(slot_a) OVER (PARTITION BY shelf_x)":"slot_a"}`, `"slot_a"`),

		pair("CVE-2026-146694/form-label", field("navigation", "item"),
			`tab_27 OR rank_x = 0`, `tab_27_or_rank_x_0`),
		pair("CVE-2026-146694/nested-label", document("sidebar", `{"choice":{"id":`, `}}`),
			`COALESCE(tab_q, 4) * 3`, `tab_q-4-3`),

		pair("CVE-2026-144879/xml-text", xml("caption", `<card><title>Sum: `, `</title></card>`),
			`{{ (17 + 2) * 3 }}`, `{{ total }}`),
		pair("CVE-2026-144879/xml-attribute", xml("badge", `<badge text="Cost: `, `"/>`),
			`${(13 + 8) / 7}`, `${cost}`),

		pair("CVE-2026-155365/preset-field", field("scale", "formula"),
			`#{(5 + 7) * 2}`, `(5 + 7) * 2`),
		pair("CVE-2026-155365/preset-array", document("ratios", `{"presets":[{"value":`, `}]}`),
			`{{ 24 / (2 + 4) }}`, `24 / (2 + 4)`),

		pair("CVE-2026-136941/inline-name", field("contact", "name"),
			`Léa <b onmouseover="">O'Neil</b>`, `Léa O'Neil`),
		pair("CVE-2026-136941/quoted-name", field("author", "alias"),
			`Ren " onfocus="" data-alias="Rio" Mei`, `Ren "Rio" Mei`),

		pair("CVE-2026-142293/marked-note", document("notes", `{"text":`, `}`),
			`New <mark onmouseenter="">colors</mark>`, `New <mark title="">colors</mark>`),
		pair("CVE-2026-142293/folding-note", field("updates", "summary"),
			`<details ontoggle=""><summary>v2.1</summary>Layout</details>`,
			`<details open=""><summary>v2.1</summary>Layout</details>`),

		pair("CVE-2026-146807/relative-location", xml("palette", `<import><source>`, `</source></import>`),
			`../../swatches/iris.mock`, `./swatches/iris.mock`),
		pair("CVE-2026-146807/backslash-location", xml("texture", `<asset location="`, `"/>`),
			`tiles\..\..\mosaic.mock`, `tiles\.\mosaic.mock`),

		// The hypothetical callback policy allows hooks.invalid and its subdomains.
		// All values here are strings in requests to the local fixture.
		pair("CVE-2026-102689/host-boundary", document("notify", `{"destination":`, `}`),
			`https://hooks.invalid.outside.invalid/notice`, `https://eu.hooks.invalid/notice`),
		pair("CVE-2026-102689/address-literal", field("callback", "target"),
			`https://192.0.2.47/receipt`, `https://hooks.invalid/receipt`),
	}
	runDecemberPairs(t, pairs, false)
}
