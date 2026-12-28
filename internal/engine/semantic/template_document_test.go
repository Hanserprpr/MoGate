package semantic

import (
	"math/rand"
	"regexp"
	"strings"
	"testing"
	"unicode"
)

func TestSafeTemplateDocument(t *testing.T) {
	for _, value := range []string{
		"Hello, {{ .Visitor | title }}.",
		"{{ upper .Heading }}\nThe report is attached.",
		"欢迎，{{ .Name | trim | capitalize }}！",
		"{{ .Currency }}\tTotal: {{ .Amount | currency }}",
		"Resumen: {{- truncate 28 .Abstract -}}.",
		"Notes:\r\n{{ indent 3 .Notes | trim | truncate 128 }}",
		"Today: {{\t.Entry\t|\ttitle\t}}",
		"Résumé — {{ lower .Author_7 }}\nLocation: {{ .City }}",
		strings.Repeat("Page {{ .Heading | upper }}\n", 16),
	} {
		if !safeTemplateDocument(value) || !safeTemplateDocument(foldWide(value)) {
			t.Errorf("rejected complete display document: %.120q", value)
		}
		if !safeTemplateEditorValue(value) || !templateAction(value) || templateExpr.MatchString(value) {
			t.Errorf("document must only explain typed formatting syntax: %.120q", value)
		}
	}
}

func TestTemplateDocumentKeepsAmbiguousFragments(t *testing.T) {
	for _, value := range []string{
		"", "plain text", "{{ upper .Place }}", "{{ .Title | title }}!",
		"{{ .First | title }} {{ .Last | title }}", "A {{ upper .Topic }} B",
		"21: {{ .Value | currency }}.", "Information: {{ .Name }}",
		"Subject: {{ 'welcome' | upper }}", "Price: {{ 123 | currency }}",
		"Subject: {{ trim \"Example\" }}", "Hello {{ member | upper }}",
		"Hello {{ .Person.Name | title }}", "Hello {{ trim .Owner.Title }}",
		"Hello {{ .User | trim }} {{ uname }}", "Text {{ .Note | indent 008 }}",
		"Prefix {{ .Title | title }} and {{ trim 'a' }}",
	} {
		if safeTemplateDocument(value) {
			t.Errorf("fragment incorrectly established a complete document: %q", value)
		}
	}
}

func TestTemplateDocumentRejectsMixedSyntax(t *testing.T) {
	const display = "Greetings, {{ .Recipient | title }}."
	for _, other := range []string{
		"{{", "}}", "{{ .Open", "{{}}", "{{ .Who || lower }}",
		"{{ .Who | trim | }}", "{{ | upper }}", "{{ .A | unknown }}",
		"{{ .A | truncate .B }}", "{{ truncate 129 .A }}", "{{ lower .A .B }}",
		"{{ .A | trim | title | upper | lower | trim }}", "{{ upper (.Name) }}",
		"{{ .Who() }}", "{{ .Who[0] }}", "{{ arbitrary .Who }}", "{{ . }}",
		"{{ .Context }}", "{{ .Server }}", "{{ .Request }}", "{{ .CredENtial }}",
		"{{ .User__Name }}", "{{ ._private }}", "{{ .ToKen }}", "{{ $.Y }}",
		"{{ if .A }}", "{{ end }}", "{{ .A := .B }}", "{{ 4 * 5 }}",
		"<br>", "#set", "${value}", "{% include %}", "<%= value %>",
		"&#123;", "%7B", "\\u007b", "\u200b", "\u202e", "\xff", "\x00",
		"ａｂ", "{{ .Ｔitle | trim }}", "{{ .T\u200bitle | trim }}",
		strings.Repeat("{{ .Page }}", 16), strings.Repeat("x", 4096),
		"{{" + strings.Repeat(" ", maxActionBytes) + ".Title }}",
	} {
		for _, value := range []string{display + " " + other, other + " " + display} {
			if safeTemplateDocument(value) {
				t.Errorf("accepted a mixed document with %.100q", other)
			}
		}
	}
}

// Frozen reference, copied before optimization.
const referenceDocumentFormatter = `[a-z]+(?: +[1-9][0-9]{0,2})?`

var referenceDocumentAction = regexp.MustCompile(`^(?:` + referenceDocumentFormatter + ` +)?\.[A-Za-z]\w*(?:[ \t]*\|[ \t]*` + referenceDocumentFormatter + `)*$`)

// referenceTemplateDocument recognizes a complete display document, not a
// standalone action or an arbitrary string a server could safely evaluate.
// The caller must independently establish the field context. Syntax alone
// cannot establish what an application's data slots and helpers are bound to.
func referenceTemplateDocument(value string) bool {
	if !safeTemplateEditorValue(value) {
		return false
	}
	var prose, formatted bool
	for {
		text, rest, open := strings.Cut(value, "{{")
		// Require a word in literal text. Keep the punctuation admitted
		// by templatePlainText, but reject width-folded letters and digits.
		previousLetter := false
		for _, r := range text {
			letter := unicode.IsLetter(r)
			if r >= 0xff01 && r <= 0xff5e && (letter || unicode.IsDigit(r)) {
				return false
			}
			prose = prose || previousLetter && letter
			previousLetter = letter
		}
		if !open {
			return prose && formatted
		}
		body, tail, closed := strings.Cut(rest, "}}")
		body = strings.Trim(strings.TrimSuffix(strings.TrimPrefix(body, "- "), " -"), " \t")
		if !closed || !referenceDocumentAction.MatchString(body) {
			return false
		}
		formatted = formatted || strings.ContainsAny(body, " |")
		value = tail
	}
}

// A transcription of the frozen function above is kept independent of the
// optimized path. Exercise complete documents, syntax boundaries, mixed
// case, Unicode letter classes, partial actions, and byte-level mutations.
func TestDocumentGrammarDifferential(t *testing.T) {
	checked, accepted := 0, 0
	check := func(v string) {
		checked++
		want := referenceTemplateDocument(v)
		if want {
			accepted++
		}
		if got := safeTemplateDocument(v); got != want {
			t.Fatalf("document mismatch on # %d, got %t, want %t: %.180q", checked, got, want, v)
		}
	}
	for _, token := range []string{"", "freemarker.template.utility.Execute", "FreemarKer.Template.Utility.JythonRuntime", "freemarker.template.utility.ObjectConstructor", "freemarker.template.utility.ExecuteX", "x.freemarker.template.utility.Execute", "同.一.篇.文字", "ａ", "“notes”", "\u200d", "\xff"} {
		for _, gap := range []string{"", " ", ".", "A", "\n"} {
			check("Heading " + token + gap + "{{ .Item | trim }}")
			check("Heading {{ upper .Page }}" + gap + token)
		}
	}
	for _, name := range []string{"config", "self", "request", "cycler", "joiner", "namespace", "lipsum", "url_for", "get_flashed_messages", "range", "_self", "app.request", "title", "trim", "__class__", "USER", "foo", "foo_bar", "ab__cd", "api_Key", "k0", "x2", "app3", "table", "ABC123", strings.Repeat("a", 64), strings.Repeat("x", 65)} {
		for _, ident := range []string{name, strings.ToUpper(name), strings.ToLower(name)} {
			for _, glue := range []string{"", " ", "   ", "\t", "\r", " \t", " \n ", "\u2003"} {
				check("Use {{ upper" + glue + "." + ident + " }}!")
				check("Example {{ ." + ident + glue + "|" + glue + "lower }}")
				check("Wrap {{- ." + ident + " -}} {{ trim .Name }}")
			}
		}
	}
	for _, width := range []string{"-1", "0", "1", "2", "9", "99", "008", "000", "012", "128", "129", "255", "256", "+2", "-0", "1.0", "2e3", "1\t", " 7", "٢", "１", "0x2", "0022"} {
		for _, gap := range []string{"", " ", "   ", "\t", " \t", "\n", " \t ", "\u2002"} {
			check("Format: {{ indent" + gap + width + gap + ".Label }}")
			check("Record {{ .X | truncate" + gap + width + " }}")
		}
	}
	for n := 0; n <= 20; n++ {
		check(strings.Repeat("Title: {{ .Main | trim }} ", n))
		check("Title: {{ .Main" + strings.Repeat(" | trim", n) + " }}")
	}
	for _, n := range []int{0, 1, 63, 64, 65, 250, 255, 256, 257, 1016, 1023, 1024, 1025, 4000, 4070, 4095, 4096, 4097} {
		check("Title {{" + strings.Repeat(" ", n) + "upper .Main }}")
		check(strings.Repeat("p", n) + " {{ .Main | title }}")
	}
	rng := rand.New(rand.NewSource(750103))
	pick := func(set []string) string { return set[rng.Intn(len(set))] }
	prefixes := []string{"upper ", "lower ", "trim ", "truncate 4 ", "indent 128 ", "capitalize ", "", "  ", "title  ", "currency "}
	words := []string{".Record", ".Person", ".Item2", ".Books", ".E", ".Page_Title", ".a1b", ".A_B"}
	outer := []string{"Memo: ", "Written by ", "Résumé de ", "Agenda — ", "Tokyo ", "欢迎，", "次号：", "Notes.\n", "รายงาน ", "Día ", "3 letters ", ""}
	pipes := []string{"| title", " | upper", " | trim | title", " | truncate 8", "| indent 48", "\t|\tlower", "", " | capitalize | trim | lower | upper"}
	markers := []string{" ", "\t", "  ", "", "- "}
	insertions := []string{"_", ".", "  ", "\t", "\n", " -", "- ", " \t ", "|", "{{", "}}", "%", "$", "~", "#", "@", "<%", "(", "9", "+", "\\", "\x00", "\xc0", "ſ", "K", "Ａ", "Δ", "，", "！", "?", "—", "\u2060", "trim", "config", "__class__", "000", " | truncate 0", " .Nested", "range"}
	for i := 0; i < 125000; i++ {
		doc := pick(outer) + "{{" + pick(markers) + pick(prefixes) + pick(words) + pick(pipes) + " }}."
		if i%4 == 0 {
			doc += "\n" + pick(outer) + "{{ " + pick(words) + pick(pipes) + " -}}"
		}
		if i%5 != 0 {
			pos := rng.Intn(len(doc) + 1)
			switch i % 3 {
			case 0:
				doc = doc[:pos] + pick(insertions) + doc[pos:]
			case 1:
				doc = doc[:pos] + doc[min(len(doc), pos+1+rng.Intn(6)):]
			case 2:
				doc = doc[:pos] + string([]byte{byte(rng.Intn(256))}) + doc[min(len(doc), pos+1):]
			}
		}
		check(doc)
	}
	t.Logf("compared=%d accepted=%d rejected=%d", checked, accepted, checked-accepted)
}

func BenchmarkDocumentGrammarPair(b *testing.B) {
	for _, tc := range []struct{ name, value string }{
		{"display", "Dear {{ .Guest | title }}, here is your programme."},
		{"helpers", "Présentation de {{ truncate 16 .Presenter | trim | title }}."},
		{"wide", "欢迎，{{ upper .Guest }}！"},
		{"many", strings.Repeat("Page {{ .Item | trim | truncate 16 }}\n", 16)},
		{"short", "{{ trim .Item }}"},
		{"invalid", "Article {{ unknown .Person }}."},
		{"plain", "Tomorrow is a public holiday."},
		{"braces", strings.Repeat("{", 4096)},
	} {
		for _, fn := range []struct {
			name string
			f    func(string) bool
		}{
			{"frozen", referenceTemplateDocument}, {"opt", safeTemplateDocument},
		} {
			b.Run(tc.name+"/"+fn.name, func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					fn.f(tc.value)
				}
			})
		}
	}
}

func BenchmarkSafeTemplateDocument(b *testing.B) {
	for _, tc := range []struct{ name, value string }{
		{"plain", "A regular line with no template syntax."},
		{"simple", "Welcome, {{ .User | title }}."},
		{"many", strings.Repeat("Item {{ .Label | trim | truncate 16 }}\n", 16)},
		{"unclosed", strings.Repeat("{", 4096)},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				safeTemplateDocument(tc.value)
			}
		})
	}
}
