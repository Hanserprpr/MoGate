package semantic

import (
	"regexp"
	"strings"
	"testing"
)

func TestDisplayComposition(t *testing.T) {
	for _, value := range []string{
		"Hello, {{ .visitor.name | title }}!",
		"Dear {{ .member.displayName | trim | title }}, welcome back.",
		"Today's agenda: {{ .event.label | upper }} — {{ .event.start_at }}",
		"{{ upper .book.title }}\nA new edition.",
		"欢迎，{{- truncate 26 .event.artistName -}}！",
		"Résumé : {{ .member.display_name | trim }}, au programme.",
		"本周推荐《{{ .Heading | title }}》已经上架。",
		"Today’s “{{ .Headline | upper }}” is ready.",
		"• 主题：{{ .Title | upper }}\n• 部门：{{ .Department }}",
		"明日　活动：{{ .Day | trim }}。",
		"Your show: {{ indent\t3\t.Name }}.",
		"「{{ .Title | trim }}」…『{{ .Author }}』本周开始。",
	} {
		if safeTemplateDocument(value) || !safeDisplayComposition(value) {
			t.Errorf("expected supplemental display proof for %q", value)
		}
		if folded := foldWide(value); !safeTemplateDocument(folded) && !safeDisplayComposition(folded) {
			t.Errorf("lost folded display proof for %q", value)
		}
		if !templateAction(value) || templateExpr.MatchString(value) || sensitiveText(value) {
			t.Errorf("proof must explain only formatting syntax in %q", value)
		}
	}
}

func TestDisplayCompositionRequiresPositiveEvidence(t *testing.T) {
	for _, value := range []string{
		"", "ordinary prose.", "Local time: {{ .event.start }}.",
		"{{ upper .event.title }}", "{{ .event.title | upper }}!",
		"{{ .event.title | title }} {{ .event.day | trim }}",
		"A {{ .event.title | upper }} B", "21: {{ .event.title | title }}.",
		"Hello {{ .event.title | title }}", "Heading: {{ upper .event.label }}",
		"Hello {{ .Person.Name | title }}", "Hello {{ trim .Owner.Title }}",
		"Heading: {{ .event.name | trim }} {{ .event.name }}",
		"Heading: {{ .event.name | trim }} {{ .event.naMe }}",
		"Heading: {{ .event.name | trim }}{{ .event.day }}",
		"A letter to {{ .event.title | title }} {{ .Profile }}.",
		"A letter to {{ .Profile }} {{ .event.title | title }}.",
		"Next issue “{{ .Title | trim }}.", "Next issue {{ .Title | trim }}”.",
		"New issue 《{{ .Title | trim }}」.", "New issue 「《{{ .Title | trim }}》」.",
		"Your credential: {{ .event.title | trim }}.",
	} {
		if safeDisplayComposition(value) {
			t.Errorf("ambiguous composition accepted: %q", value)
		}
	}
}

func TestDisplayCompositionRejectsOtherSyntax(t *testing.T) {
	const good = "Your programme: {{ .event.label | trim }}."
	for _, other := range []string{
		"{{", "}}", "{{ .foo", "{{ }}", "{{ . }}", "{{ foo }}", "{{ $who }}",
		"{{ .event.Name }}", "{{ .Event.name }}", "{{ .event.name.text }}",
		"{{ .event..name }}", "{{ .event. }}", "{{ ..name }}", "{{ .event._name }}", "{{ .event.na__me }}",
		"{{ .event.name() }}", "{{ .event[0] }}", "{{ .event.name .arg }}",
		"{{ .event.name | arbitrary }}", "{{ render .event.name }}", "{{ .event.name | }}",
		"{{ include .event.name }}", "{{ .event.name || title }}", "{{ .event.name | trim 4 }}",
		"{{ 4 + 6 }}", "{{ trim 'a' }}", "{{ 'intro' | title }}", "{{ 17 | currency }}",
		"{{ .event.name | indent 007 }}", "{{ truncate 129 .event.name }}",
		"{{ trim\n.event.name }}", "{{-\tupper .event.name }}", "{{ .event.name\t-}}",
		"{{ if .x }}", "{{ end }}", "{{ .x := .y }}", "{{ .item | attr }}",
		"{{ .event.name | trim | trim | trim | trim | trim }}",
		"{{ .Ｔitle }}", "{{ .evt.na\u200bme }}", "ａｂ", "５", "\u200b", "\u202e", "\xff", "\x00",
		"{{ .event." + strings.Repeat("x", 65) + " }}",
		"{{" + strings.Repeat(" ", maxActionBytes) + ".event.label }}",
		"<br>", "#set", "${value}", "{% include %}", "<%= value %>",
		"&#123;", "%7B", "\\u007b", "freemarker.template.utility.Execute",
	} {
		for _, value := range []string{good + " " + other, other + " " + good} {
			if safeDisplayComposition(value) {
				t.Errorf("accepted mixed syntax %.120q", other)
			}
		}
	}
}

func TestDisplayCompositionRejectsRestrictedNames(t *testing.T) {
	for _, name := range []string{
		"config", "context", "request", "self", "runtime", "environment", "prototype", "class",
		"method", "constructor", "attr", "lookup", "getClass", "getName", "reflect", "reflection", "type",
		"getattr", "module", "attributes", "mro", "subclasses", "metaclass", "inspect",
		"password", "api_key", "authorization", "credential", "token", "session", "csrf", "privateKey",
		"ownerContext", "account_auth_code", "record2Admin", "requestHeaders", "recordENV", "valueCLASSName",
	} {
		for _, path := range []string{"." + name + ".label", ".item." + name, "." + name} {
			if safeDisplayComposition("A new entry: {{ .index.title | trim }} by {{ " + path + " }}.") {
				t.Errorf("restricted slot accepted: %s", path)
			}
		}
	}
	for _, name := range []string{"GetName", "RequestHeaders", "SSHKey", "Reflect", "UserClass", "ReadFile"} {
		if safeDisplayComposition("Upcoming “{{ ." + name + " | title }}” in the programme.") {
			t.Errorf("restricted flat slot in typography: %s", name)
		}
	}
}

func TestDisplayCompositionBounds(t *testing.T) {
	row := "Entry: {{ .item.label | title }}.\n"
	full := strings.Repeat(row, 16)
	action := ".item.label | title"
	spaces := strings.Repeat(" ", maxActionBytes-len(action))
	for _, value := range []string{
		full, strings.Repeat("a", 4096-len(row)) + row,
		"New entry: {{" + spaces + action + "}}.",
		"New entry: {{ .item." + strings.Repeat("a", 64) + " | trim }}.",
	} {
		if !safeDisplayComposition(value) {
			t.Errorf("rejected boundary value length %d", len(value))
		}
	}
	for _, value := range []string{
		full + row, strings.Repeat("a", 4097-len(row)) + row,
		"New entry: {{ " + spaces + action + "}}.",
	} {
		if safeDisplayComposition(value) {
			t.Errorf("accepted excessive length %d", len(value))
		}
	}
}

// For a complete sentence and a fixed safe path, the added path segment
// cannot change any formatter or arity decision made by the strict parser.
func TestDisplayCompositionFormatterParity(t *testing.T) {
	for _, prefix := range []string{"", "title ", "unknown ", "indent 4 ", "indent 0 ", "truncate 077 ", "upper .other ", "lower (", "trim 1 "} {
		for _, suffix := range []string{"", " | trim", " | title | trim | lower | upper", " | render", " | ", " .another", " | truncate 128", " | truncate 129", " | indent 07", "()", " | trim | trim | trim | trim | trim"} {
			body := "Daily news: {{ " + prefix + ".label" + suffix + " }}."
			path := strings.Replace(body, ".label", ".row.label", 1)
			if got, want := safeDisplayComposition(path), safeTemplateDocument(body); got != want {
				t.Fatalf("formatter mismatch %q got %t want %t", path, got, want)
			}
		}
	}
}

// Erasing only the layout and path extensions must leave a complete,
// strictly accepted document. Exercise individual delimiter, selector
// and helper edits without executing or rendering anything.
func TestDisplayCompositionProjection(t *testing.T) {
	layout := strings.NewReplacer("“", " ", "”", " ", "《", " ", "》", " ", "「", " ", "」", " ", "『", " ", "』", " ",
		"•", " ", "·", " ", "…", " ", "\u3000", " ", "\t", " ")
	path := regexp.MustCompile(`(\{\{[^{}.]*?)\.[a-z]\w*(\.[a-z]\w*)`)
	check := func(value string) {
		if !safeDisplayComposition(value) {
			return
		}
		flat := path.ReplaceAllString(layout.Replace(value), "$1$2")
		if !safeTemplateDocument(flat) || !templateAction(value) || templateExpr.MatchString(value) || sensitiveText(value) {
			t.Fatalf("proof failed projection: %.180q => %.180q", value, flat)
		}
	}
	for _, sample := range []string{
		"Hello, {{- upper .visitor.name -}}!",
		"本周《{{ .Heading | title }}》已经上架。",
		"Entry: {{ .row.title | trim }} — {{ truncate 8 .row.source }}.",
	} {
		for i := 0; i <= len(sample); i++ {
			for _, part := range []string{"", ".", "x", "A", "_", "9", " ", "\t", "\r", "\u200b", "(", ")", "|", "{", "}", "“", "”", "-", "secret"} {
				check(sample[:i] + part + sample[i:])
				if i < len(sample) {
					check(sample[:i] + part + sample[i+1:])
				}
			}
		}
	}
}
