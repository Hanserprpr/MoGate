package semantic

import (
	"encoding/json"
	"io"
	"strings"
	"testing"
)

// Keep the two proofs independent. In particular, accepting one slot
// from each grammar must not authorize a mixed paragraph.
func TestComposedDisplayUnion(t *testing.T) {
	for _, tc := range []struct {
		value                      string
		composition, interpolation bool
	}{
		{"News: {{ .edition.title | trim }}.", true, true},
		{"书目：{{ .book.title | title }}。", true, false},
		{"Your next topic is **{{ .talk.title | title }}**.", true, false},
		{"Your next topic is \"{{ .talk.title | title }}\".", false, true},
		{"新书推荐{{ .book.title | trim }}。", false, true},
		{"Upcoming: {{ .Title | title }}.", true, false},
		{"Your topic is **{{ .title | trim }}** by \"{{ .speaker }}\".", false, false},
		{"Your topic is \"{{ .title | trim }}\" by **{{ .speaker }}**.", false, false},
		{"Your topic is \"{{ .title | trim }}\" by {{ .Speaker }}.", false, false},
		{"{{ .Speaker }} presents \"{{ .title | trim }}\".", false, false},
		{"Your topic is \"{{ .title | trim }}\" by {{ .row.index }}.", false, false},
		{"{{ .row.index }} presents \"{{ .title | trim }}\".", false, false},
		{"Today's selection is {{ .book.title }}.", false, false},
	} {
		if safeDisplayComposition(tc.value) != tc.composition || presentationDocument(tc.value) != tc.interpolation ||
			composedDisplay(tc.value) != (tc.composition || tc.interpolation) {
			t.Errorf("unexpected paragraph evidence for %q", tc.value)
		}
	}
}

func TestPresentationDocument(t *testing.T) {
	a := New()
	for _, value := range []string{
		"欢迎收听{{ .episode.title | trim }}。",
		"Your selection is \"{{ .item.name | title }}\".",
		"Hello {{ .person.name | title }}!",
		"{{ .item.title | trim }}\r\n本期内容\r\n{{ .item.caption }}",
		"{{ .item.title | trim }}来自{{ .owner.name }}",
		"当前读数为{{ printf \"%.2f\" .sensor.reading }}。",
		"Today's speaker is \"{{- title\t.guest.display_name -}}\".",
		"今日精选《{{ .record.title | trim | toUpper }}》。",
		"À l’affiche, \"{{ .film.name | truncate 128 }}\".",
	} {
		if safeTemplateDocument(value) || safeDisplayComposition(value) {
			t.Errorf("expected a supplemental proof for %q", value)
		}
		if !presentationDocument(value) || !presentationDocument(foldWide(value)) ||
			!templateAction(value) || templateExpr.MatchString(value) || sensitiveText(value) || decode(value) != value {
			t.Errorf("expected an unambiguous display paragraph: %q", value)
		}
		wire, err := json.Marshal(map[string]string{"text": value})
		if err != nil {
			t.Fatal(err)
		}
		for _, input := range []sample{jsonPost("/draft", string(wire)), form("/entry", value)} {
			req := input.request()
			decision := a.Detect(site, req, "", nil)
			got, err := io.ReadAll(req.Body)
			req.Body.Close()
			if decision.Action != "" || err != nil || string(got) != input.body {
				t.Errorf("unexpected body review in %s for %q: %+v %v", input.contentType, value, decision, err)
			}
		}
		if got := a.Detect(site, search(value).request(), "", nil); got.Action != "block" {
			t.Errorf("query lost its independent finding for %q: %+v", value, got)
		}
	}
}

func TestPresentationDocumentRequiresProse(t *testing.T) {
	for _, value := range []string{
		"", "Today's forecast.", "{{ .row.title | trim }}", "\"{{ .row.title | trim }}\"!",
		"A {{ .row.title | trim }} B.", "ID {{ .row.title | trim }}.", "Topic: {{ .row.title | trim }}",
		"Welcome {{ .row.title | trim }}", "Welcome {{ .row.title }}!",
		"{{ .row.title | trim }}\n{{ .row.second }}", "{{ .row.title | trim }} and {{ .row.tiTle }}",
		"Upcoming {{ .row.title | trim }} {{ .row.second }}", "Upcoming {{ .row.title | trim }}{{ .row.second }}.",
		"Your selection is \"{{ .item.name | title }}.", "Your selection is {{ .item.name | title }}\".",
		"Your selection is \" {{ .item.name | title }} \".", "Your selection is \"{{ .item.name | title }} now\".",
		"Your selection is “\"{{ .item.name | title }}\"”.", "Your selection is ' {{ .item.name | title }}.",
		"Your selection is 「{{ .item.name | title }}』.", "Your selection is {{ .item.name | title }}”.",
		"Your token is \"{{ .item.name | title }}\".", "Your to\u0301ken is \"{{ .item.name | title }}\".",
	} {
		if presentationDocument(value) {
			t.Errorf("accepted ambiguous paragraph %q", value)
		}
	}
}

func TestPresentationDocumentActionBoundary(t *testing.T) {
	for _, expr := range []string{
		"person.name | title", "person.name | truncate: 16", ".Person.name | title", ".person.Name | title",
		".Name | trim", ".person_name.other.more", ".person..name", ".person._name", ".person[name]",
		".item.title | render", ".row.name | title 2", ".row.name | trim |", ".row.name | indent 003",
		".row.name | trim | lower | upper | title | trim", "other .row.name", "upper (.row.name)", "trim .a .b",
		".item.name()", "if .shown", "end", ".row.name = .other", ".row.name + 2", "7 | currency",
		".item.getName", ".item.class", ".item.memberToken", ".item.access_key", ".record2Admin",
		".item.debug", ".item.dump", ".item.index", ".row.nil", ".record._", ".row.na__me",
		"printf \"%s\" .title", "printf \"%#v\" .info", "printf \"%02d\" .count", "printf \"%.7f\" .price",
		"printf \"%d %d\" .x .y", "printf .format .x", "printf \"%d\" .Price", ".amount | printf \"%.2f\"",
		"printf \"%.2f\" .x | trim", "printf \"%.1f\" .row.x.y", "printf \"%d\" .row.total 1",
	} {
		if presentationDocument("Your selection is \"{{ .row.title | trim }}\" and {{ " + expr + " }}.") {
			t.Errorf("accepted unrelated expression %q", expr)
		}
	}
	for _, spec := range []string{"%d", "%f", "%.0f", "%.1f", "%.2f", "%.3f", "%.4f", "%.5f", "%.6f"} {
		if !presentationDocument("本次读数为{{ printf \"" + spec + "\" .reading.value }}。") {
			t.Errorf("lost numeric display %q", spec)
		}
	}
	const display = "Your selection is \"{{ .row.name | trim }}\"."
	for _, other := range []string{
		"{{", "}}", "{{ }}", "{{ .a {{ .b }} }}", "{% other %}", "${other}", "<b>", "&#123;", "%7b",
		"\\u007b", "\u200d", "\u202e", "\x00", "\xff", "Ａ", "｛", "}", "{}", "{{ .row.ａ }}",
	} {
		for _, value := range []string{display + " " + other, other + " " + display} {
			if presentationDocument(value) {
				t.Errorf("accepted mixed syntax %q", value)
			}
		}
	}
}

func TestPresentationDocumentBounds(t *testing.T) {
	const row = "Today's subject is \"{{ .row.title | trim }}\".\n"
	const action = ".row.title | trim"
	for _, extra := range []int{0, 1} {
		for _, value := range []string{
			strings.Repeat(row, 16+extra),
			strings.Repeat("a", 4096-len(row)+extra) + row,
			"Welcome {{" + strings.Repeat(" ", maxActionBytes-len(action)+extra) + action + "}}!",
			"Welcome {{ ." + strings.Repeat("a", 64+extra) + ".name | title }}!",
			"Welcome {{ .item." + strings.Repeat("a", 64+extra) + " | title }}!",
		} {
			if got := presentationDocument(value); got != (extra == 0) {
				t.Errorf("unexpected boundary decision %t with extra=%d, length=%d", got, extra, len(value))
			}
		}
	}
}

func TestPresentationDocumentJSON(t *testing.T) {
	const value = "Your selection is \"{{ .member.name | title }}\"."
	wire, err := json.Marshal(map[string]string{"text": value})
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		string(wire),
		strings.ReplaceAll(string(wire), `\"`, `\u0022`),
		strings.ReplaceAll(string(wire), "{{", `\u007b\u007b`),
		strings.ReplaceAll(string(wire), `\"`, `\\\"`),
		strings.TrimSuffix(string(wire), "}") + `,"other":"a\"b"}`,
	} {
		req := jsonPost("/page", body).request()
		decision := New().Detect(site, req, "", nil)
		got, err := io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil || string(got) != body {
			t.Fatalf("changed request body: %v", err)
		}
		if body == string(wire) && decision.Action != "" || body != string(wire) && decision.Action != "block" {
			t.Errorf("unexpected decision for %s: %+v", body, decision)
		}
	}
}
