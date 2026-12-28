package semantic

import (
	"math/rand"
	"strings"
	"testing"
)

// Compare the cheap necessary conditions with the underlying detectors.
// Exercise literal punctuation, different casings, Unicode folds and
// adjacent tokens without using an application-specific vocabulary.
func TestScannerConditions(t *testing.T) {
	atoms := []string{
		"", " ", "\t", "(", ")", "[", "]", "?", ":", ".", "..", "/", "\\", "=", "#", "$", "_", "__", "}", "{", "!", "'", "\"", "+", "\x60",
		"title", "title.case", "section.value", "catalog", "group", "sort", "template", "on", "location", "document", "domain", "window", "cookie",
		"é", "℃", "Ω", "注释", "K", "ſ", "\u3000", "\xff", "\x00", "name='note'", "項目",
		".ini", ".ht", "id_rsa", "id_rſa", "wp-config.php", ".htaccess", "BoOt.INI", "win.ini", "folder/thing", "../", "User.Name",
		"category.foo.bar", "OnFocus=note", " 'onOpen=event( ", "window.location", "document.DOMAIN", "document?.cookie",
		"document.\\u0064omain", "document [\"domain\"]", "window?.location", "window/*text*/.location", "document . cookie",
		"{{ .Data | upper }}", "x {{ 4 + 6 }} y", "sample ?new()", "_self.env.registerUndefinedFilterCallback", "FreeMarker.template.utility.Execute", "FreemarKer.template.utility.Execute",
		"win.i''ni", "wp-config.ph\"\"p", "id_\\rsa", "/etc/passw?", "/etc/shad[w-z]w",
	}
	validate := func(s string) {
		t.Helper()
		if !localFileCandidate(s) && lfiExpr.MatchString(s) {
			t.Fatalf("missed file marker in %q", s)
		}
		clean := shellUnquote(s)
		if !localFileCandidate(clean) && lfiExpr.MatchString(clean) ||
			!strings.Contains(clean, "/") && globPath(clean, "/etc/passwd", "/etc/shadow") {
			t.Fatalf("missed cleaned path in %q", s)
		}
		if !eventAssignment(s) && (eventCode.MatchString(s) || breakoutEvent.MatchString(s)) {
			t.Fatalf("missed event assignment in %q", s)
		}
		if !jsTextCandidate(s) && strings.ContainsAny(s, "(.[=\x60") {
			start := skipSpace(s)
			if jsSink(s) || len(start) > 1 && strings.ContainsAny(start[:1], "'\"\x60}])") && jsSink(start[1:]) {
				t.Fatalf("missed JS marker in %q", s)
			}
		}
		if got, want := hasTemplateSyntax(s), templateAction(s) || templateExpr.MatchString(s); got != want {
			t.Fatalf("template mismatch in %q: got %v want %v", s, got, want)
		}
	}
	for _, s := range atoms {
		validate(s)
		validate(strings.ToUpper(s))
		validate(strings.ToLower(s))
	}
	random := rand.New(rand.NewSource(638))
	for range 12000 {
		var b strings.Builder
		for n := 1 + random.Intn(6); n > 0; n-- {
			b.WriteString(atoms[random.Intn(len(atoms))])
		}
		validate(b.String())
	}
}
