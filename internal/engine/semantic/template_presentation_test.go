package semantic

import (
	"encoding/json"
	"io"
	"strings"
	"testing"
	"text/template/parse"
)

func TestDisplayPresentation(t *testing.T) {
	helpers := map[string]any{
		"trim": true, "title": true, "toUpper": true, "toLower": true, "trimSpace": true,
		"snakecase": true, "kebabcase": true, "camelcase": true, "nindent": true, "trunc": true,
	}
	a := New()
	for _, value := range []string{
		"New issue: **{{ .edition.headline | trim | toUpper }}**.",
		"Message du jour\u00a0: «\u202f{{ .item.title | trimSpace }}\u202f».",
		"Re\u0301sume\u0301 de {{ .member.name | title }}.",
		"¿Ya conoces a {{ .speaker.name | title }}?",
		"مرحباً، {{ .visitor.name | trim }}؟",
		"दिन का नाम: {{ .event.name | title }}।",
		"商品情報・本日限定：{{ .item.title | title }}！",
		"Next release: {{ trunc 18 .version.label | snakecase }}.",
		"Morning news: {{ .entry.text | nindent 4 }}.",
		"New format: {{ .topic | kebabcase }} — {{ camelcase .section }}",
		"Featured: ‹{{ toLower .entry.caption }}›.",
		"New issue: “{{ .row.name | trimSpace }}.”",
		"À lire : «\u202f{{ .article.title | title }}!\u202f»",
		"本期推荐：「{{ .article.title | trim }}。」",
	} {
		if safeTemplateDocument(value) || !safeDisplayComposition(value) || !safeDisplayComposition(foldWide(value)) ||
			!templateAction(value) || templateExpr.MatchString(value) || sensitiveText(value) {
			t.Errorf("expected a pure formatted paragraph: %q", value)
		}
		// Check the independent parser's structure without evaluating any action.
		if trees, err := parse.Parse("message", value, "", "", helpers); err != nil || len(trees) != 1 {
			t.Fatalf("invalid action structure in %q: %v", value, err)
		}
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []sample{
			jsonPost("/notes", `{"note":`+string(raw)+`}`),
			form("/page", value),
			post("/piece", "application/xml", "<a><b>"+value+"</b></a>"),
		} {
			r := tc.request()
			if got := a.Detect(site, r, "", nil); got.Action != "" {
				t.Errorf("unexpected decision for %q in %s: %+v", value, tc.contentType, got)
			}
			b, err := io.ReadAll(r.Body)
			r.Body.Close()
			if err != nil || string(b) != tc.body {
				t.Fatal("body replay changed")
			}
		}
		if got := a.Detect(site, search(value).request(), "", nil); got.Action != "block" {
			t.Errorf("query lost its original finding for %q: %+v", value, got)
		}
	}
}

func TestDisplayPresentationBoundaries(t *testing.T) {
	const display = "Your selection: **{{ .item | toUpper }}**."
	for _, value := range []string{
		"{{ .item | toUpper }}", "**{{ .item | title }}**",
		"Title: **{{ .item | title }}**", "Title: **{{ .item }}**.",
		"New issue: “{{ .row.name | trimSpace }}”",
		"New issue: “{{ .row.name | trimSpace }}.›",
		"New issue: “{{ .Name | title }}.”",
		"Title: *{{ .item | title }}*.", "Title: **{{ .item | title }}*.",
		"Title: **{{ .item | title }} ***.", "Title: **{{ .item | title }} text**.",
		"Title: **{{ .item | title }}****{{ .name }}**.",
		"Title: **{{ .item | title }}{{ .name }}**.",
		"Title: **{{ .Item | title }}**.", "Item: {{ .Name | title }}؟",
		"News: {{ .label | toUpper }} by {{ .Author }}.",
		"News: {{ .Author }} followed by {{ .label | toUpper }}.",
		"Title: «{{ .item | title }}›.", "Title: «‹{{ .item | title }}›».",
		"Title: {{ .item | title }}\u0301.", "Fo\u0300\u0301o: {{ .item | title }}.",
		"To\u0301ken: {{ .item | title }}.", "Freemarke\u0301r.template.utility.Execute: {{ .item | trim }}.",
		"Title: {{ .item | title }}.\u034f", "Title: {{ .item | trim }}\ufe0f.",
		"Title: {{ .item\u0301 | title }}.", "Title: {{ .item\u00a0| trim }}.",
	} {
		if safeDisplayComposition(value) {
			t.Errorf("ambiguous paragraph accepted: %q", value)
		}
	}
	for _, expr := range []string{
		"toUpper .Item", "toUpper .row.Title", ".item.getName | trimSpace", ".item.name.text | toLower",
		"toLower .recordEnv", ".privateKey | camelcase", ".request | snakecase",
		"toLower .item .other", "toUpper .item | trimSpace 1", ".item | nindent",
		".item | nindent 0", "nindent 04 .item", "trunc 129 .item", ".item | trunc -5",
		"trunc .width .item", ".item | nindent 1 2", ".item | trunc 0x18",
		"toUpper (.item)", ".item[0] | toLower", "$name | title", "item | trimSpace",
		"unknown .item", ".item | toUpper | toLower | trimSpace | trim | title",
	} {
		if safeDisplayComposition("Selected items: {{ " + expr + " }}.") {
			t.Errorf("unexpected action accepted: %s", expr)
		}
	}
	for _, extra := range []string{
		"{{ 1 + 2 }}", "{{ .record.Method }}", "{{ .getSecret }}", "{{ .thing | custom }}", "{{ end }}",
		"{{ .note | }}", "{{ .a.b.c }}", "${other}", "<b>display</b>", "{% include %}", "&#123;", "%7b",
	} {
		for _, value := range []string{display + " " + extra, extra + " " + display} {
			if safeDisplayComposition(value) {
				t.Errorf("accepted unrelated syntax: %q", value)
			}
		}
	}
	for _, tc := range []sample{
		jsonPost("/a", `{"note":"`+display+`","other":"{{ 1 + 2 }}"}`),
		jsonPost("/a", `{"note":"`+display+`","other":"`+display+`"}`),
		jsonPost("/a", `{"credential":"`+display+`"}`),
		form("/page", display+" {{ unknown .note }}"),
		form("/page", display).with("Cookie", "x={{ 1 + 2 }}"),
	} {
		r := tc.request()
		if got := New().Detect(site, r, "", nil); got.Action != "block" {
			t.Errorf("unexplained request: %+v", got)
		}
		r.Body.Close()
	}
}

func TestDisplayPresentationWidths(t *testing.T) {
	for _, width := range []string{"", "00", "0", "1", "7", "08", " 9", "128", "129", "+2", "-7", "1.2", "٢"} {
		for _, action := range []string{".text | nindent " + width, "trunc " + width + " .text"} {
			ref := strings.NewReplacer("nindent", "indent", "trunc", "truncate").Replace(action)
			if got, want := safeDisplayComposition("Daily news: {{ "+action+" }}."), safeTemplateDocument("Daily news: {{ "+ref+" }}."); got != want {
				t.Errorf("width check mismatch for %q", action)
			}
		}
	}
}
