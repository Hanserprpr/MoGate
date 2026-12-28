package semantic

import (
	"strings"
	"testing"
)

func TestOptionalDisplay(t *testing.T) {
	for _, value := range []string{
		"{{if .venue}}The choir meets at {{.venue}}.{{end}}",
		"本周活动。{{ if .visit.guideName }}今天的向导是「{{ .visit.guideName }}」。{{ else }}本日自由参观。{{ end }}欢迎参加！",
		"{{ if\t.shift_2 }}{{ .shift_2 }} is our next rotation!\n{{else}}The schedule isn't ready.{{ end }}",
		"{{if .heading}}Votre cafe\u0301 propose «{{.heading}}».{{end}}",
	} {
		if !templateAction(value) || !optionalDisplay(value) {
			t.Errorf("expected one optional display in %q", value)
		}
	}
}

func TestOptionalDisplayRejectsOtherActions(t *testing.T) {
	const valid = "{{ if .hall }}Tours start at {{ .hall }}.{{ else }}Please wait outside.{{ end }}"
	for _, slot := range []string{
		".Hall", ".room.Hall", ".Room.hall", ".day.room.hall", ".room..hall", ".room.", "hall", "$hall",
		".secret", ".room.apiKey", ".room.ownerToken", ".room.get", ".room.if", ".room.nil",
		".room.__hall", ".room.名", ".h\u200ball", ".ｈall", ".h-all", ".1hall", "." + strings.Repeat("a", 65),
	} {
		if optionalDisplay(strings.ReplaceAll(valid, ".hall", slot)) {
			t.Errorf("accepted slot %q", slot)
		}
	}
	for _, change := range [][2]string{
		{"if .hall", "if .haLL"}, {"if .hall", "if .lane"}, {"if .hall", "if .hall .lane"},
		{"if .hall", "if true"}, {"if .hall", "if (.hall)"}, {"if .hall", "if eq .hall 1"},
		{"if .hall", "if.hall"}, {"if .hall", "if\n.hall"}, {"if .hall", "range .hall"},
		{"if .hall", "if .hall | lower"}, {"{{ .hall }}", "{{ upper .hall }}"},
		{"{{ .hall }}", "{{ .hall | trim }}"}, {"{{ .hall }}", "{{ .hall }} and {{ .hall }}"},
		{"{{ .hall }}", "{{ if .hall }}{{ .hall }}{{ end }}"}, {"{{ .hall }}", "the gallery"},
		{"{{ if", "{{- if"}, {"{{ .hall }}", "{{ .hall -}}"}, {"{{ else }}", "{{- else }}"},
		{"{{ else }}", "{{ else if .hall }}"}, {"{{ end }}", "{{ end -}}"}, {"{{ end }}", "{{ end }"},
		{"{{ end }}", "{{ else }}Another stop is available.{{ end }}"}, {"{{ end }}", ""},
		{"Please wait outside.", "Please wait at {{ .hall }}."}, {"{{ .hall }}", "{{{" + " .hall }}}"},
		{"if .hall", "if " + strings.Repeat(" ", maxActionBytes) + ".hall"},
	} {
		if optionalDisplay(strings.Replace(valid, change[0], change[1], 1)) {
			t.Errorf("accepted replacement of %q with %q", change[0], change[1])
		}
	}
}

func TestOptionalDisplayRequiresIndependentProse(t *testing.T) {
	const start = "The annual concert is coming. {{if .piece}}"
	const show = "We will perform “{{.piece}}”."
	const end = "{{end}} Thank you for attending."
	for _, fragment := range []string{
		"{{.piece}}.", "Title: {{.piece}}.", "We will perform {{.piece}}", "We will perform “{{.piece}}.",
		"Please play '{{.piece}}'.", "Where is {{.piece}}? More text", "Here is a secret {{.piece}}.",
		show + "{{else}}", show + "{{else}}Soon.", show + "{{else}}No music today",
		show + "{{else}}No music today.\u200b", show + "{{else}}This to\u0301ken is missing.",
		"We will perform “{{.piece}}.{{else}}Another title.”",
	} {
		if optionalDisplay(start + fragment + end) {
			t.Errorf("accepted incomplete or ambiguous branch %q", fragment)
		}
	}
	value := start + show + end
	for _, extra := range []string{"{{.piece}}", "{{end}}", "{", "}", "＜", "“", "’", "password", "%20", "\x00", "\xff", "--", value} {
		if optionalDisplay(extra+value) || optionalDisplay(value+extra) {
			t.Errorf("accepted extra text %q", extra)
		}
	}
	limit := value + strings.Repeat(" ", 4096-len(value))
	if !optionalDisplay(limit) || optionalDisplay(limit+" ") {
		t.Error("expected a 4096-byte limit")
	}
}
