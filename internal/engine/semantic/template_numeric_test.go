package semantic

import (
	"encoding/json"
	"io"
	"net/url"
	"strings"
	"testing"
	"text/template/parse"
)

func TestNumericDisplay(t *testing.T) {
	for _, body := range []string{
		`Total amount: {{ printf "%.2f" .subtotal }}.`,
		`新到货物：{{ printf "%d" .shipment.boxCount }} 件。`,
		`Station reading: {{- printf "%.0f" .level -}}.`,
		`Forecast for {{ .place }}: {{ printf "%f" .weather.degree }} degrees.`,
		"Measured distance: {{ printf\t\"%.6f\" .position.x }}.",
	} {
		if !safeDisplayComposition(body) || !templateAction(body) || templateExpr.MatchString(body) {
			t.Errorf("invalid decision %q", body)
		}
		trees, err := parse.Parse("body", body, "", "", map[string]any{"printf": true})
		if err != nil || len(trees) != 1 {
			t.Fatal("invalid presentation syntax", err)
		}
		wire, err := json.Marshal(map[string]string{"article": body, "label": "展示"})
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []sample{
			jsonPost("/notice", string(wire)),
			post("/entry", "application/x-www-form-urlencoded", url.Values{"message": {body}}.Encode()),
			post("/draft", "application/xml", "<plan><row>"+body+"</row></plan>"),
		} {
			req := tc.request()
			got := New().Detect(site, req, "", nil)
			if got.Action != "" {
				t.Errorf("expected bounded format in %s %q: %+v", tc.contentType, body, got)
			}
			b, e := io.ReadAll(req.Body)
			req.Body.Close()
			if e != nil || string(b) != tc.body {
				t.Fatal("request changed")
			}
		}
		if got := New().Detect(site, search(body).request(), "", nil); got.Action != "block" {
			t.Errorf("lost ordinary detection: %+v", got)
		}
	}
}

func TestNumericDisplayRequiresOneTypedSlot(t *testing.T) {
	const pipe = `Stock level: {{ .level | printf "%.2f" }}.`
	if safeDisplayComposition(pipe) {
		t.Fatal("numeric format cannot explain a command pipeline")
	}
	if v := New().Detect(site, form("/notice", pipe).request(), "", nil); v.RuleID != "sem-cmdi-chain" || v.Action != "block" {
		t.Fatalf("independent evidence lost: %+v", v)
	}
	for _, spec := range []string{"", "%s", "%v", "%#v", "%q", "%p", "%t", "%x", "%[1]d", "%*d", "%10d", "%10.2f", "%.7f", "%.02f", "%f%f", "total %f", "42", "%g"} {
		for _, input := range []string{`printf "FORMAT" .value`, `.value | printf "FORMAT"`} {
			if safeDisplayComposition("Item price: {{ " + strings.Replace(input, "FORMAT", spec, 1) + " }}.") {
				t.Errorf("accepted format %q", spec)
			}
		}
	}
	for _, part := range []string{
		`printf "%d" .`, `printf "%d" .Value`, `printf "%d" .item.Method`, `printf "%d" .item.value.other`,
		`printf "%d" .thing..name`, `printf "%d" .item.credential`, `printf "%d" .system.user`,
		`printf "%d" "1"`, `printf "%d" .a .b`, `printf .format .a`, `printf "%d" ( .a )`,
		`.a | printf "%d" .b`, `.a | printf "%d" | trim`, `unknown "%d" .value`, `.x | printf '%d'`,
		"\nprintf \"%d\" .value", "\u00a0printf \"%d\" .value", "printf \"%f\" .value\n",
	} {
		if safeDisplayComposition("Items pending: {{ " + part + " }}.") {
			t.Errorf("accepted unrelated expression %q", part)
		}
	}
	const action = `{{ printf "%.2f" .price }}`
	for _, text := range []string{action, "Intro " + action, "Costs " + action + " {{ .Owner }}.", "Book: " + action + " {{ 4 + 6 }}."} {
		if safeDisplayComposition(text) {
			t.Errorf("accepted ambiguous display: %q", text)
		}
	}
	const doc = `{"x":"Order total: {{ printf \"%.2f\" .price }}."`
	for _, tail := range []string{`,"bad\"key":"ok"}`, `,"y":"a\"b"}`, `,"X":3}`, `,"y":"{{ 2 + 4 }}"}`, `,"n":[]}`, `,"i":` + strings.Repeat("2", metadataBytes+1) + "}"} {
		r := jsonPost("/item", doc+tail).request()
		if got := New().Detect(site, r, "", nil); got.Action != "block" {
			t.Errorf("unverified sibling %q: %+v", tail, got)
		}
		r.Body.Close()
	}
}
