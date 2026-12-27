//go:build cvecheck

package main

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
)

// Frozen after the semantic package. Only the loopback proxy sees these
// inert inputs. Application behavior and actual exploitability are untested.
func TestDecemberThirdHoldout(t *testing.T) {
	query := func(key string) func(string) sample {
		return func(v string) sample { return get("/fixture/third/view?" + key + "=" + url.QueryEscape(v)) }
	}
	order, dest := query("column"), query("redirectTo")
	article := func(v string) sample {
		return jsonPost("/fixture/third/article", fmt.Sprintf(`{"draft":{"heading":%q}}`, v))
	}
	cell := func(v string) sample { return form("/fixture/third/profile", v) }
	media := func(v string) sample {
		return jsonPost("/fixture/third/media", fmt.Sprintf(`{"clips":[{"source":%q}]}`, v))
	}
	xml := func(doc string) sample { return post("/fixture/third/document", "application/xml", doc) }
	upload := func(name, content string) sample {
		const boundary = "FixtureDec28"
		body := "--" + boundary + "\r\nContent-Disposition: form-data; name=\"asset\"; filename=\"" + name + "\"\r\nContent-Type: application/octet-stream\r\n\r\n" + content + "\r\n--" + boundary + "--\r\n"
		return post("/fixture/third/asset", "multipart/form-data; boundary="+boundary, body)
	}
	pairs := []decemberPair{
		{"77209/priority", order("CASE tier WHEN 4 THEN 6 ELSE 8 END"), order("tier")},
		{"77209/function", order("ABS(weight - 19)"), order("weight DESC")},
		{"156310/literal", article("Topic {{ 'Sepia' | capitalize }}"), article("Topic {{ category }}")},
		{"156310/collection", article("{{ ['fog','sun'] | sort }}"), article("Forecast [fog, sun]")},
		{"154999/drive", upload("Q:/fixture/paper.txt", "paper"), upload("paper.txt", "paper")},
		{"154999/relative", upload("R:notice.txt", "notice"), upload("R-notice.txt", "notice")},
		{"155671/host", dest("//other.example.invalid/welcome"), dest("/welcome")},
		{"155671/port", dest("//images.example.invalid:8443/icon"), dest("/images/icon")},
		{"156086/clip", media("https://172.20.4.8/art"), media("https://art.example.invalid/art")},
		{"156086/xml", xml("<clip><src>https://[fd42::a]/thumb</src></clip>"), xml("<clip><src>https://media.example.invalid/thumb</src></clip>")},
		{"159700/markup", cell("<script>/* autumn */</script>"), cell("A. O’Neil")},
		{"159700/attribute", cell(`<b onmouseover="/* autumn */">June</b>`), cell("<b>June</b>")},
		{"119590/subset", xml(`<!DOCTYPE item SYSTEM "urn:fixture:catalog"><item/>`), xml("<!DOCTYPE item><item/>")},
		{"119590/declaration", xml(`<!DOCTYPE card [<!ENTITY shade SYSTEM "urn:fixture:shade">]><card/>`), xml(`<!DOCTYPE card [<!ENTITY shade "blue">]><card/>`)},
		{"87751/html", upload("leaf.html", "<script>/* leaf */</script>"), upload("leaf.html", "<p>leaf</p>")},
		{"87751/svg", upload("sky.svg", `<svg onload="/* sky */"><title>sky</title></svg>`), upload("sky.svg", "<svg><title>sky</title></svg>")},
	}
	counts := map[string]int{}
	seen := map[sample]bool{}
	for _, p := range pairs {
		id, _, _ := strings.Cut(p.label, "/")
		counts[id]++
		if p.signal.method != p.control.method || p.signal.contentType != p.control.contentType {
			t.Fatal(p.label)
		}
		for _, s := range []sample{p.signal, p.control} {
			if seen[s] || !strings.HasPrefix(s.path, "/fixture/third/") {
				t.Fatal(p.label)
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
