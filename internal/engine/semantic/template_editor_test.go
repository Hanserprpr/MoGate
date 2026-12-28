package semantic

import (
	"regexp"
	"strings"
	"testing"
)

func TestTemplateEditorProof(t *testing.T) {
	for _, value := range []string{
		"Dear {{ owner }}, your order is ready.",
		"您好，{{ .Account.DisplayName }}！",
		"{{- upper .Region -}} — {{ .Document.Summary | trim | truncate 24 }}",
		"{{ indent 3 .Text }}", "{{ 'First entry' | capitalize }}",
		"{{ trim \"First entry\" }}", "{{ 175 | currency }}",
		"{{ .Data.Label | trim | upper | title | truncate 16 }}",
		strings.Repeat("{{ .Page }}", 16),
	} {
		if !safeTemplateEditorValue(value) {
			t.Errorf("display fragment rejected: %q", value)
		}
	}
	for _, value := range []string{
		"", "ordinary text", "{{ }}", "{{ . }}", "{{ unclosed", "}} stray {{ a }}",
		"{{ .Name }} {", "{{ author }}{{", "{{ .a..b }}", "{{ a.b.c.d.e }}",
		"{{ .A | }}", "{{ lower .x | truncate }}", "{{ upper .x .y }}",
		"{{ .A | upper | lower | title | trim | capitalize }}", "{{ indent 129 .Label }}",
		"{{ indent -1 .x }}", "{{ .A | trim 'x' }}", "{{ someHelper .Field }}",
		"{{ .Object | unknown }}", "{{ .Object.method() }}", "{{ x | attr('name') }}",
		"{{ .Info.__class__ }}", "{{ .rEquest.Path }}", "{{ .Config.Value }}", "{{ .Environment.Path }}",
		"{{ lower .Entry.Secret }}", "{{ .Record.Api_Key }}", "{{ context }}", "{{ .User.getClass }}",
		"{{ end }}", "{{ define \"name\" }}", "{{ .Data | safe }}", "{{ upper $var }}",
		"{{ 'unterminated }}", "{{ trim 'a' 'b' }}", "{{ 5 * 12 }}", "{{ f(1) }}",
		"{{ .Title }} {% include 'x' %}", "{{ .Title }} ${other}", "{{ .Title }} <b>html</b>",
		"{{ .Title }} %7B", "{{ .Title }} &#123;", "{{ .Title }} \\u0041", "{{ .Ti\u200btle }}",
		"{{ .Title }} ｛", "{{ .Title }} \x00", "{{ .Title }} \xff", "{{ .Title }} {{ .server }}",
		strings.Repeat("{{ x }}", 17), strings.Repeat("a", 4096) + "{{ .A }}",
		"{{" + strings.Repeat(" ", maxActionBytes) + ".X}}",
	} {
		if safeTemplateEditorValue(value) {
			t.Errorf("unexpected proof: %.100q", value)
		}
	}
}

func TestDefaultTemplateGates(t *testing.T) {
	// Preserve the old syntax detector even for legacy unclosed prefixes.
	for _, v := range []string{
		"{system(", "{$smarty.version", "{{ 7 * 11 }}", "<%= 3 + 4 %>",
		"#set($var = 1)", "__class__", "freemarker.template.utility.ObjectConstructor",
		"{{ .Login | title }}", "{{ label .Thing }}", "{{ 'x' | trim }}",
		"{{ malformed | }}", "{{ .Plain }}", "ordinary text", "word with.dotted.name",
		strings.Repeat("{", 50<<10), strings.Repeat("{{ ", 20) + "{{ .Page | upper }}",
	} {
		want := templateExpr.MatchString(v) || templateAction(v)
		if hasTemplateSyntax(v) != want {
			t.Errorf("inconsistent template gates for %.80q", v)
		}
	}
	// Being a valid formatting fragment alone cannot relax the default.
	for _, v := range []string{"{{ upper .Dept }}", "{{ .Item | title }}", "{{ 15 | currency }}"} {
		if !safeTemplateEditorValue(v) || New().Detect(site, search(v).request(), "", nil).RuleID != "sem-ssti" {
			t.Errorf("default template detection changed: %q", v)
		}
	}
}

func TestExtraCandidateParity(t *testing.T) {
	// Use each bare regexp, not the previous gate, as the source of truth.
	// Cover alternatives with distinct required punctuation independently.
	for _, tc := range []struct {
		name      string
		expr      *regexp.Regexp
		candidate func(string) bool
		samples   []string
	}{
		{"mongo", mongoExpr, mongoCandidate, []string{
			"$ne:", "[$gt]", "' || 1 == 1", "'; return", "this.enabled != 1", "this.value == 0",
			"this.label.match (", "db.logs.find (", "while (true)", "sleep (5)", "xſleep (1)",
			"return 0", "return this.item", "return 'draft'",
		}},
		{"code", codeExpr, codeCandidate, []string{
			"<?php", "%x{", "%x(", "${ @helper (", "eval ( $_x", "assert ( $_x", "system (", "passthru (",
			"shell_exec (", "proc_open (", "popen (", "pcntl_exec (", "call_user_func (", "create_function (",
			"preg_replace ( '/a/e'", "Runtime.getRuntime ( ).exec (", "ProcessBuilder (", "Class.forName (",
			"__import__ (", "os.system (", "subprocess.run (", "eval ( compile (", "Kernel.exec (", "IO.popen (",
			"execSync (", "spawnSync (", "process.mainModule.require (", "org.springframework.cglib",
			"java.lang.Runtime", "java.lang.ProcessBuilder", "Open3.capture", "Open3.capture2",
			"Open3.capture2e", "Open3.capture3", "child_process", "ScriptEngineManager", "xſcriptEngineManager",
		}},
		{"ldap", ldapExpr, ldapCandidate, []string{
			"( & ( a =", "* ) ( (", ") ( & (", ") ( key = *", "a) ( !", ") \x00", ":2.5.13.1:=", ":dn:",
		}},
		{"rfi", rfiExpr, rfiCandidate, []string{"jar:file:", "JaR:http:", "jar:https:", "zip://", "php://filter"}},
		{"authority", authorityExpr, rfiCandidate, []string{"https://a@b"}},
		{"ssi", ssiExpr, ssiCandidate, []string{"<!--# echo", "<esi:include"}},
		{"xxe", xxeExpr, xxeCandidate, []string{
			"<!doctype x public '", "<!entity % name", "<xi:include href=", "<xsl:import",
			"document('https://", "<xsd:import schemaLocation='//", "<a xsi:namespace='//",
		}},
		{"cve", cveExpr, cveCandidate, []string{"${jndi:", "class.module.classLoader", "claſſ.module.claſſloader"}},
		{"template", templateExpr, hasTemplateSyntax, []string{
			"{{ 2 + 5 }}", "{{ request }}", "{% set a=f() %}", "#{Runtime}", "*{2*3}", "~{2*3}",
			"<%= 6 - 5 %>", "<#assign var>", "?new()", "freemarker.template.utility.Execute",
			"#set($", "$class.inspect", "$a.getClass()", "#foreach(getClass",
			"{$smarty.name", "{php}", "{system(", "{if x}(", "_self.env.registerUndefinedFilterCallback", "__class__",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, sample := range tc.samples {
				if !tc.expr.MatchString(sample) {
					t.Errorf("sample does not exercise regexp: %q", sample)
					continue
				}
				folded := strings.NewReplacer("S", "ſ", "K", "K").Replace(strings.ToUpper(sample))
				for _, variant := range []string{sample, strings.ToUpper(sample), folded} {
					for _, space := range []string{" ", "\t", "\n", "\f", "\r", "\r\n"} {
						for _, prefix := range []string{"", "Report: ", "备注。", "x"} {
							value := prefix + strings.ReplaceAll(variant, " ", space)
							if tc.expr.MatchString(value) && !tc.candidate(value) {
								t.Errorf("gate missed regexp match: %q", value)
							}
						}
					}
				}
			}
		})
	}
}

func BenchmarkTemplateEditorProof(b *testing.B) {
	for _, sample := range []struct{ name, value string }{
		{"basic", "Summary: {{ .Item | title }}"},
		{"many", strings.Repeat("{{ .Order.Total | currency }} ", 16)},
		{"rejected", strings.Repeat("{", 4096)},
	} {
		b.Run(sample.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				safeTemplateEditorValue(sample.value)
			}
		})
	}
}
