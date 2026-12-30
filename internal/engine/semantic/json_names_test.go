package semantic

import (
	"maps"
	"strings"
	"testing"
)

func TestJSONNameBinding(t *testing.T) {
	const raw = `{"a":[null,{},[],[true,2.00e+2],{"key":"text"}],"empty":[],"b":{}}`
	want := map[string]string{
		"json.a": "5", "json.a.0": "", "json.a.3": "2", "json.a.3.0": "true", "json.a.3.1": "2.00e+2",
		"json.a.4.key": "text", "json.empty": "", "json.b": "",
	}
	check := func(body string, args map[string]string, expected bool) {
		t.Helper()
		var s scan
		r := jsonNameReview{inner: fieldInspector{visit: s.fieldVisitor(false)}}
		if r.document(strings.NewReader(body), args, 0) != expected {
			t.Errorf("expected binding=%t for %s, residual=%v", expected, body, args)
		}
	}
	check(raw, maps.Clone(want), true)
	for k := range want {
		missing := maps.Clone(want)
		delete(missing, k)
		check(raw, missing, false)
		different := maps.Clone(want)
		different[k] += "!"
		check(raw, different, false)
	}
	extra := maps.Clone(want)
	extra["json.a.1"] = ""
	check(raw, extra, false)
	check(raw+" null", maps.Clone(want), false)
	check(`{"a":[{"x":true}],"a.0":{"y":false}}`, map[string]string{
		"json.a": "1", "json.a.0.x": "true", "json.a.0.y": "false",
	}, false)
	check(`{"a":[`+strings.Repeat("{},", 192)+`{}]}`, map[string]string{"json.a": "193"}, false)
	deep := strings.Repeat(`{"x":`, 13) + "0" + strings.Repeat("}", 13)
	check(deep, map[string]string{"json" + strings.Repeat(".x", 13): "0"}, false)
}

func TestJSONNameMarks(t *testing.T) {
	for _, name := range []string{"/data/पाठ/春季", "ภาษาไทย", "books/个人开发"} {
		if !simpleJSONName(name) {
			t.Errorf("rejected %q", name)
		}
	}
	for _, name := range []string{"\u093e", "a\u093e", "आ/\u093e", "本\ufe0f", "本\u034f", "a\u200db", "other/*"} {
		if simpleJSONName(name) {
			t.Errorf("accepted %q", name)
		}
	}
}
