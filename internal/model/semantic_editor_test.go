package model

import (
	"fmt"
	"strings"
	"testing"
)

func TestSemanticEditorValidation(t *testing.T) {
	base := SemanticEditor{"POST", "/v2/workspace/save", "json", "/document/1/body", "sql"}
	good := []SemanticEditor{base, {"GET", "/", "query", "panel.script", "template"}, {"PATCH", "/document/", "multipart", "Text-1", "sql"},
		{"PUT", "/v1/report", "xml", "/root/_text", "template"}, {"POST", "/new", "form", "text", "sql"}}
	if err := ValidateSemanticEditors(good); err != nil {
		t.Fatal(err)
	}
	other := base
	other.Language = "template"
	if ValidateSemanticEditors([]SemanticEditor{base, other}) == nil {
		t.Fatal("conflicting languages accepted")
	}
	other.Field = strings.ToUpper(other.Field)
	if ValidateSemanticEditors([]SemanticEditor{base, other}) == nil {
		t.Fatal("ambiguous spelling accepted")
	}
	all := make([]SemanticEditor, MaxSemanticEditors+1)
	for i := range all {
		all[i] = base
		all[i].Field = fmt.Sprintf("/doc/%d", i)
	}
	if ValidateSemanticEditors(all[:MaxSemanticEditors]) != nil || ValidateSemanticEditors(all) == nil {
		t.Fatal("wrong editor limit")
	}
	for i, bad := range []SemanticEditor{
		{"GET", "/doc", "json", "/name", "sql"}, {"DELETE", "/doc", "query", "text", "sql"},
		{"POST", "/doc", "cookie", "name", "sql"}, {"PUT", "/doc", "form", "/nested", "sql"},
		{"POST", "/doc", "form", "name", "any"}, {"POST", "/doc", "xml", "name", "template"},
	} {
		if bad.Valid() {
			t.Errorf("accepted invalid case %d", i)
		}
	}
	for _, path := range []string{"", "raw", "/doc//*", "/doc/*", "/../", "/doc/./start", "/a//b", "/d%6Fc", "/doc?edit=1", "/doc#form", "/a\\b", "/" + strings.Repeat("x", 256)} {
		e := base
		e.Path = path
		if e.Valid() {
			t.Errorf("accepted path %q", path)
		}
	}
	for _, key := range []string{"", "/", "/*", "/./a", "/a/../b", "/a//b", "/a/", "/a[0]", "/a%2fb", "/" + strings.Repeat("x", 128), strings.Repeat("/a", 17)} {
		e := base
		e.Field = key
		if e.Valid() {
			t.Errorf("accepted field %q", key)
		}
	}
	a := Site{SemanticEditors: good}
	b := a
	NormalizeSite(&b)
	b.SemanticEditors[0].Language = "template"
	if a.SemanticEditors[0].Language != "sql" {
		t.Fatal("normalization aliased editorial policy")
	}
}
