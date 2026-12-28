package semantic

import (
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// The fast reader is allowed to avoid token allocations, never to discard
// duplicate names or change the canonical, private or decoded field flags.
func TestJSONViewEquivalence(t *testing.T) {
	check := func(doc string) {
		t.Helper()
		data := []byte(doc)
		for _, canonical := range []bool{true, false} {
			var want, got []field
			reference := fieldInspector{visit: func(f field) { want = append(want, f) }}
			reference.complete = true
			decoder := json.NewDecoder(bytes.NewReader(data))
			decoder.UseNumber()
			ok := reference.jsonFields(decoder, field{Location: "json", canonical: canonical}, 0)
			ok = ok && utf8.Valid(data) && json.Valid(data)

			fast := fieldInspector{visit: func(f field) { got = append(got, f) }}
			fast.complete = true
			actual := fast.inspectJSON(data, canonical)
			if actual != ok || fast.complete != reference.complete || !slices.Equal(got, want) {
				t.Fatalf("JSON %.90q (canonical %t) validity %t/%t, completeness %t/%t, fields %d/%d",
					doc, canonical, actual, ok, fast.complete, reference.complete, len(got), len(want))
			}
		}
	}
	for _, v := range []string{
		"", " \n\t", "null", "true", "-4.7E+5", "\r\n[\"\"]\t",
		`{"a":"first","a":false,"a":["second",{},[]]}`,
		`{"a\tb":"\n  \t","next":"more\r\n","nested":{"z":"\u003c正文\u003e"}}`,
		`{"\r":"before\t\u003e","next":{"a\u003c":"after\n\u003c\u003e"}}`,
		`{"line":"first\nsecond\r\nthird","quote":"\"","number":123}`,
		`{"tail":"something\t\\n\u003c"}`, `"\t\n\r"`, `"\u003e"`, `"abc\n\u263a"`,
		`{"a":"\u003c","a":"\u003e","a":"\t"}`,
		`{"before":1,"last":"ok"}[]`, `{"x":"truncated",`,
		`{"x":"\uD83D\uDE42"}`, `{"esc":"quote\" slash\\"}`, `{"x":"\q"}`,
		"{\"x\":\"\xff\"}", `{"token":[{"n":"a","n":"b"}],"sibling":"ok"}`,
	} {
		check(v)
	}
	for _, depth := range []int{jsonMaxDepth - 1, jsonMaxDepth, jsonMaxDepth + 1} {
		for _, leaf := range []string{"{}", `{"z":1}`, `""`, "false", "[]"} {
			check(strings.Repeat("[", depth) + leaf + strings.Repeat("]", depth))
		}
	}
	for _, key := range []string{"", "topic", "notes[]", "a..b", "name%00", "pass%77ord", "API-Key", "$next", "普通", "\u212Aey"} {
		for _, v := range []string{`null`, `"-] ,:{["`, `"apple"`, `"A+B%20"`, `"V2VsY29tZQ=="`, `"こんにちは"`, `{"x":true,"y":-4.3e-9}`, `["leaf",null,{},false]`} {
			check("{\n\"" + key + "\" \t: [ " + v + " , { \"other\": " + v + " } ], \"" + key + "\" : " + v + ", \"next\": \"tail\" }")
		}
	}
}

func TestJSONEditorViewEquivalence(t *testing.T) {
	rules := editorTestSite("sql", "json", "/rows/1/text").SemanticEditors
	check := func(t *testing.T, doc string) {
		t.Helper()
		var got, want []field
		ref := fieldInspector{visit: func(f field) { want = append(want, f) }, editor: &editorScope{source: "json", rules: rules}}
		fast := fieldInspector{visit: func(f field) { got = append(got, f) }, editor: &editorScope{source: "json", rules: rules}}
		ref.complete, fast.complete = true, true
		d := json.NewDecoder(strings.NewReader(doc))
		d.UseNumber()
		ok := ref.jsonFields(d, field{Location: "json", canonical: true}, 0)
		if fast.inspectJSON([]byte(doc), true) != ok || !slices.Equal(got, want) || fast.editor.invalid != ref.editor.invalid || fast.editor.seen != ref.editor.seen || fast.complete != ref.complete {
			t.Fatalf("editor evidence differs for %.100q", doc)
		}
	}
	for _, doc := range []string{
		`{"rows":[null,{"text":"SELECT name FROM items"}]}`,
		`{"rows":[null,{"text":"SELECT name\nFROM items WHERE id \u003e 10"}]}`,
		`{"rows":[null,{"text":"SELECT name\tFROM items","TEXT":"\u003c"}]}`,
		`{"rows":[0,{"text":"SELECT name FROM items","TEXT":3}]}`,
		`{"rows":[0,{"text":"SELECT name FROM items"}],"rows":[]}`,
		`{"rows":[{"text":"SELECT region FROM areas"},{"text":"SELECT name FROM items"}]}`,
		`{"rows/1/text":"SELECT name FROM items"}`,
		`{"rows":{"1":{"text":"SELECT name FROM items"}}}`,
		`{"rows":[0,{"text":"SELECT name FROM items"}],"extra":` + strings.Repeat("[", 18) + `true` + strings.Repeat("]", 18) + `}`,
	} {
		check(t, doc)
	}
}

func TestSensitiveTextEquivalence(t *testing.T) {
	if sensitiveFragments == nil {
		t.Fatal("sensitive field prefilter disabled")
	}
	for _, pattern := range []string{"a?", "ab|c", "^$", "x+", "[a-z]", "(?"} {
		if requiredFragments(pattern) != nil {
			t.Fatalf("unsafe rejection filter for %q", pattern)
		}
	}
	for _, term := range []string{"authorization", "cookie", "token", "password", "passwd", "passphrase", "secret", "apikey", "api_key", "api-key", "session", "credential", "csrf", "signature", "referer", "auth", "pwd", "key", "ſecret", "Key", "ordinary", "red", "to", "a", "ok", "foo.bar", "中文"} {
		for _, prefix := range []string{"", "x", "_", "1", ".", " ", "文"} {
			for _, suffix := range []string{"", "suffix", "-", "2", "."} {
				for _, v := range []string{term, strings.ToUpper(term)} {
					key := prefix + v + suffix
					if sensitiveText(key) != sensitiveField.MatchString(key) {
						t.Fatalf("sensitive key classification changed for %q", key)
					}
				}
			}
		}
	}
}

type countedBody struct {
	io.Reader
	reads, closes int
}

func (b *countedBody) Read(p []byte) (int, error) { b.reads++; return b.Reader.Read(p) }
func (b *countedBody) Close() error               { b.closes++; return nil }

func TestReplayAfterInspection(t *testing.T) {
	for _, input := range []struct {
		data    string
		failure error
	}{
		{"", nil}, {"one pass", nil}, {"partial read", io.ErrUnexpectedEOF},
		{strings.Repeat("abc", maxBody/3+7), nil},
	} {
		source := &countedBody{Reader: strings.NewReader(input.data)}
		if input.failure != nil {
			source.Reader = io.MultiReader(source.Reader, readFailure{input.failure})
		}
		r := extractRequest("text/plain", "")
		r.Body = source
		want := input.data[:min(len(input.data), maxBody+1)]
		first, err := capture(r)
		if string(first) != want || err != input.failure {
			t.Fatalf("first capture %d %v", len(first), err)
		}
		reads := source.reads
		for range 4 {
			next, err := capture(r)
			if !bytes.Equal(first, next) || err != input.failure || source.reads != reads {
				t.Fatal("untouched prefix or error changed")
			}
		}
		n := min(len(input.data), 3)
		buf := make([]byte, n)
		if _, err := io.ReadFull(r.Body, buf); err != nil || string(buf) != input.data[:n] {
			t.Fatal("prefix read failed")
		}
		left, err := capture(r)
		if string(left) != input.data[n:min(len(input.data), n+maxBody+1)] || err != input.failure {
			t.Fatal("partial recapture failed")
		}
		rest, err := io.ReadAll(r.Body)
		if string(rest) != input.data[n:] || err != input.failure {
			t.Fatal("body replay mismatch")
		}
		if err := r.Body.Close(); err != nil || source.closes != 1 {
			t.Fatal("source close not forwarded exactly once")
		}
	}
}
