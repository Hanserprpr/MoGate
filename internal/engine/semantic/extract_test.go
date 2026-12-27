package semantic

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"unicode/utf16"
)

func wire16(text string, le, bom bool) string {
	var order binary.AppendByteOrder = binary.BigEndian
	if le {
		order = binary.LittleEndian
	}
	if bom {
		text = "\ufeff" + text
	}
	var data []byte
	for _, u := range utf16.Encode([]rune(text)) {
		data = order.AppendUint16(data, u)
	}
	return string(data)
}

func extractRequest(media, body string) *http.Request {
	r := httptest.NewRequest("POST", "/", strings.NewReader(body))
	if media != "" {
		r.Header.Set("Content-Type", media)
	}
	return r
}

func requireView(t *testing.T, r *http.Request, want field) bool {
	t.Helper()
	var got []field
	found := false
	complete := extract(r, func(f field) {
		got = append(got, f)
		if f.Location == want.Location && f.Name == want.Name && f.Value == want.Value {
			if f != want {
				t.Errorf("unexpected provenance %+v, want %+v", f, want)
			}
			found = true
		}
	})
	if !found {
		t.Fatalf("missing %+v among %+v", want, got)
	}
	return complete
}

func TestExtractAlternateText(t *testing.T) {
	for _, tc := range []struct{ wire, want string }{
		{"%uFF1C%U0073cript%u003E", "<script>"},
		{"%253Cu%2520%253E", "<u >"},
		{"中文　Ａｂ０！～", "中文 Ab0!~"},
		{"%uD83D%uDE03", "😃"},
		{`\u003cscript\x3E`, "<script>"},
		{`\uD83D\uDE03`, "😃"},
		{"+ADw-script+AD4-", "<script>"},
		{"+ADwAIQ-DOCTYPE", "<!DOCTYPE"},
		{"+-+ADw-", "+<"},
		{"%C0%AE%C0%AF%C0%BC%C1%9C%E0%80%AF%E0%80%AE", "./<\\/."},
	} {
		t.Run(tc.wire, func(t *testing.T) {
			r := extractRequest("", "")
			r.Header.Set("X-Test", tc.wire)
			complete := requireView(t, r, field{Location: "header", Name: "X-Test", Value: tc.want, canonical: tc.wire == "%253Cu%2520%253E"})
			if strings.HasPrefix(tc.wire, "%C0") && complete {
				t.Error("invalid UTF-8 considered complete")
			}
		})
	}
	for _, v := range []string{"A+B", "+-", "+AGE-", "+ADx-", "+ADw", "+A-", "+2AA-", "+" + strings.Repeat("A", maxBase64+1) + "-"} {
		if utf7Syntax(v) != v {
			t.Errorf("invalid or inert UTF-7 changed: %q", v)
		}
	}
	for _, v := range []string{"\xe0\x82\x80", "\xc0a", "\xe0\x80", "\xc2\xa0"} {
		if overlongASCII(v) != v {
			t.Errorf("non-ASCII or incomplete sequence changed: %q", v)
		}
	}
	for _, v := range []string{"%uD800", "%uFFF", "%U00x1", `\xGG`, `\uDC00`} {
		if unescapeUnits(v) != v {
			t.Errorf("bad escape changed: %q", v)
		}
	}
}

func TestExtractUTF16Carriers(t *testing.T) {
	const text = "<script>😃"
	for _, le := range []bool{false, true} {
		for _, bom := range []bool{false, true} {
			raw := wire16(text, le, bom)
			for _, v := range []string{raw, url.QueryEscape(raw), url.QueryEscape(url.QueryEscape(raw))} {
				for _, loc := range []string{"query", "cookie", "header", "form"} {
					r := extractRequest("", "")
					key := "X"
					switch loc {
					case "query":
						r.URL.RawQuery = "X=" + v
					case "cookie":
						r.Header.Set("Cookie", "X="+v)
					case "header":
						r.Header.Set("X", v)
					case "form":
						r = extractRequest("text/plain; charset=utf-16", v)
						key = ""
					}
					if requireView(t, r, field{Location: loc, Name: key, Value: text}) {
						t.Errorf("%s UTF-16 permitted override", loc)
					}
				}
			}
			for _, tc := range []struct{ media, body, loc string }{
				{"application/json", `{"a":"<script>😃"}`, "json"},
				{"application/x-www-form-urlencoded", "a=" + url.QueryEscape(text), "form"},
			} {
				body := wire16(tc.body, le, bom)
				r := extractRequest(tc.media, body)
				if requireView(t, r, field{Location: tc.loc, Name: "a", Value: text}) {
					t.Error("UTF-16 body was complete")
				}
				if replayed, err := io.ReadAll(r.Body); err != nil || string(replayed) != body {
					t.Error("changed replay bytes")
				}
			}
		}
	}
	for _, v := range []string{"a\x00b\x00", "abc\x00d\x00ef", "\xfe\xff\xd8\x00", "\xff\xfeA"} {
		if _, ok := utf16Text(v); ok {
			t.Errorf("accepted %q", v)
		}
	}
}

func TestExtractBase64Carriers(t *testing.T) {
	const text = "<script>alert('1')</script>"
	enc := base64.StdEncoding.EncodeToString([]byte(text))
	escaped := url.QueryEscape(enc)
	for _, tc := range []struct{ loc, key, media, body string }{
		{"path", "", "", ""}, {"query", "q", "", ""}, {"header", "X", "", ""}, {"cookie", "X", "", ""},
		{"form", "q", "application/x-www-form-urlencoded", "q=" + escaped},
		{"form", "q", "", "q=" + escaped}, {"form", "q", "application/xml", "q=" + escaped},
		{"form", "", "text/plain", enc}, {"json", "q", "application/json", `{"q":"` + enc + `"}`},
	} {
		r := extractRequest(tc.media, tc.body)
		switch tc.loc {
		case "path":
			r.URL.Path = "/api/" + enc + "/end"
		case "query":
			r.URL.RawQuery = "q=" + enc
		case "header":
			r.Header.Set("X", " \t\""+escaped+"\" ")
		case "cookie":
			r.Header.Set("Cookie", "X=\""+escaped+"\"")
		}
		requireView(t, r, field{Location: tc.loc, Name: tc.key, Value: text, base64Decoded: true})
	}
	slash := "???>>>abc"
	token := base64.StdEncoding.EncodeToString([]byte(slash))
	r := extractRequest("", "")
	r.URL.Path = "/api/" + token
	r.URL.RawPath = "/api/" + url.QueryEscape(token)
	requireView(t, r, field{Location: "path", Name: "", Value: slash, base64Decoded: true})
	for _, wire := range []string{wire16("<script>", true, false), wire16("<script>", false, true), "%u003Cscript%u003E", "+ADw-script+AD4-", "&lt;script&gt;", `\x3cscript\x3e`, "＜script＞"} {
		r := extractRequest("", "")
		r.Header.Set("X", base64.StdEncoding.EncodeToString([]byte(wire)))
		requireView(t, r, field{Location: "header", Name: "X", Value: "<script>", base64Decoded: true})
	}
}

func TestExtractBase64Limits(t *testing.T) {
	encode := func(v string) string { return base64.StdEncoding.EncodeToString([]byte(v)) }
	for _, v := range []string{"<svg>", "ab;cd", "???>>>abc"} {
		if got, ok := tryDecodeBase64(strings.ReplaceAll(encode(v), "+", " ")); !ok || got != v {
			t.Errorf("lost %q", v)
		}
	}
	for _, v := range []string{encode("abcde"), encode("abcd"), encode("abc;d\x01"), "eyJabc.abc.def", strings.Repeat("abcdef12", 8), base64.RawStdEncoding.EncodeToString([]byte("<script>"))} {
		if _, ok := tryDecodeBase64(v); ok {
			t.Errorf("decoded %q", v)
		}
	}
	r := extractRequest("", "")
	r.Header.Set("X", encode(encode("<script>abc")))
	extract(r, func(f field) {
		if f.Value == "<script>abc" {
			t.Error("recursive Base64")
		}
	})
}

func TestExtractFileMetadata(t *testing.T) {
	var b bytes.Buffer
	m := multipart.NewWriter(&b)
	p, err := m.CreateFormFile("file", "＜note＞.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(p, "binary-marker\x00"); err != nil {
		t.Fatal(err)
	}
	if err = m.WriteField("after", "ok"); err != nil {
		t.Fatal(err)
	}
	if err = m.Close(); err != nil {
		t.Fatal(err)
	}
	r := extractRequest(m.FormDataContentType(), b.String())
	if requireView(t, r, field{Location: "form", Name: "file", Value: "<note>.txt"}) {
		t.Fatal("file permitted override")
	}
	requireView(t, r, field{Location: "form", Name: "after", Value: "ok", canonical: true})
	extract(r, func(f field) {
		if strings.Contains(f.Value, "binary-marker") {
			t.Fatal("inspected file bytes")
		}
	})
}

func TestExtractMalformed(t *testing.T) {
	r := extractRequest("application/json", `{"q":"\x3cscript\x3e"}`)
	if requireView(t, r, field{Location: "json", Value: `{"q":"<script>"}`, private: true}) {
		t.Fatal("malformed JSON considered complete")
	}
	for _, q := range []string{"q=%zz", "q=%FF", "%ff=v", "q=%00", "q=%25C0%25BC"} {
		r := extractRequest("", "")
		r.URL.RawQuery = q
		if extract(r, func(field) {}) {
			t.Errorf("complete for %q", q)
		}
	}
	r = extractRequest("", "")
	r.URL.RawQuery = "q=+ADw-script+AD4-"
	requireView(t, r, field{Location: "query", Name: "q", Value: "<script>"})
}

func TestExtractASCIIAllocations(t *testing.T) {
	r := httptest.NewRequest("GET", "/api/v1/items?q=hello", nil)
	r.Header.Set("X-Request-Id", "0123456789abcdef0123456789abcdef")
	if n := testing.AllocsPerRun(100, func() { extract(r, func(field) {}) }); n != 0 {
		t.Errorf("ASCII request allocated %.1f times", n)
	}
}

func BenchmarkExtractViews(b *testing.B) {
	for _, q := range []string{"hello", "0123456789abcdef0123456789abcdef", "%u003Cscript%u003E", "+ADw-script+AD4-", "PHNjcmlwdD4=", "%00%3C%00s%00%3E"} {
		b.Run(q, func(b *testing.B) {
			r := httptest.NewRequest("GET", "/api/v1/items", nil)
			r.URL.RawQuery = "q=" + q
			b.ReportAllocs()
			for b.Loop() {
				extract(r, func(field) {})
			}
		})
	}
}

func TestExtractMixedFormEncoding(t *testing.T) {
	for _, le := range []bool{true, false} {
		raw := wire16("<script>", le, false)
		for _, value := range []string{raw, url.QueryEscape(raw)} {
			r := extractRequest("application/x-www-form-urlencoded", "q="+value)
			if requireView(t, r, field{Location: "form", Name: "q", Value: "<script>"}) {
				t.Fatal("binary form allowed review")
			}
		}
	}
}

func TestExtractCanonicalEvidence(t *testing.T) {
	r := extractRequest("", "")
	r.URL.RawQuery = "q=" + url.QueryEscape("普通　＜ｐ＞文字＜／ｐ＞")
	requireView(t, r, field{Location: "query", Name: "q", Value: "普通　＜ｐ＞文字＜／ｐ＞", canonical: true})
	requireView(t, r, field{Location: "query", Name: "q", Value: "普通 <p>文字</p>"})
	for _, raw := range []string{`{"q":"x=y"}`, ` [ "q=value" ]`, `<p data-q="x=y">`} {
		r := extractRequest("text/plain", raw)
		extract(r, func(f field) {
			if f.Location == "form" && f.Name != "" {
				t.Errorf("treated markup as form: %+v", f)
			}
		})
	}
}

func TestExtractURLValues(t *testing.T) {
	for _, v := range []string{"file:///etc/", "http://example.com@[::ffff:216.58.214.206]", "https://user@localhost/a", "https://example.org/path?a=1&b=2"} {
		r := httptest.NewRequest("GET", "/search?q="+url.QueryEscape(v), nil)
		if !requireView(t, r, field{Location: "query", Name: "q", Value: v, canonical: true}) {
			t.Errorf("incomplete URL %q", v)
		}
	}
}

func TestExtractUTF16SplitAlignment(t *testing.T) {
	const text = "alpha=beta"
	for _, le := range []bool{false, true} {
		raw := wire16(text, le, false)
		for _, fragment := range []string{"\x00" + raw, raw + "\x00", raw + "!", wire16(text, le, true) + "!"} {
			for _, loc := range []string{"query", "form"} {
				wire := "key=" + fragment + "&next=value"
				r := extractRequest("", "")
				if loc == "form" {
					r = extractRequest("application/x-www-form-urlencoded", wire)
				} else {
					r.URL.RawQuery = wire
				}
				if requireView(t, r, field{Location: loc, Name: "key", Value: text}) {
					t.Error("partial UTF-16 permitted override")
				}
			}
		}
	}
	for _, v := range []string{"ab\x00cdef", "\x00abcdef", "\xff\xfe\x00\xd8!"} {
		if _, ok := utf16Text(v); ok {
			t.Errorf("accepted weak distribution or dangling surrogate %q", v)
		}
	}
}

func TestExtractWholeUTF16Params(t *testing.T) {
	const text = "a=one&b=two=three"
	for _, le := range []bool{false, true} {
		for _, bom := range []bool{false, true} {
			raw := wire16(text, le, bom)
			for _, wire := range []string{raw, url.QueryEscape(raw), strings.ReplaceAll(raw, "\x00", "%00")} {
				for _, loc := range []string{"query", "form"} {
					r := extractRequest("", "")
					if loc == "form" {
						r = extractRequest("application/x-www-form-urlencoded", wire)
					} else {
						r.URL.RawQuery = wire
					}
					if requireView(t, r, field{Location: loc, Value: text}) {
						t.Error("whole UTF-16 permitted override")
					}
					requireView(t, r, field{Location: loc, Name: "b", Value: "two=three"})
				}
			}
		}
	}
	for _, bom := range []string{"%fF%Fe", "%Fe%fF"} {
		r := extractRequest("", "")
		r.URL.RawQuery = bom + url.QueryEscape(wire16("中文", bom == "%fF%Fe", false))
		requireView(t, r, field{Location: "query", Value: "中文"})
	}
}

func TestExtractWrappedBase64(t *testing.T) {
	const text = ">>>message"
	token := base64.StdEncoding.EncodeToString([]byte(text))
	if !strings.Contains(token[1:len(token)-1], "+") {
		t.Fatal("fixture needs an internal plus")
	}
	for _, sep := range []string{"", "\r", "\n", "\r\n"} {
		wire := token[:6] + sep + token[6:]
		r := extractRequest("", "")
		r.Header.Set("X", wire)
		requireView(t, r, field{Location: "header", Name: "X", Value: text, base64Decoded: true})
		requireView(t, extractRequest("text/plain", wire), field{Location: "form", Name: "", Value: text, base64Decoded: true})
		param := "q=" + strings.ReplaceAll(url.QueryEscape(wire), "%2B", "+")
		r.URL.RawQuery = param
		requireView(t, r, field{Location: "query", Name: "q", Value: text, base64Decoded: true})
		requireView(t, extractRequest("application/x-www-form-urlencoded", param), field{Location: "form", Name: "q", Value: text, base64Decoded: true})
	}
	for _, invalid := range []string{"PHN\ndmc+=", "YWJj\r\nZGVmZ2h!", "YWJj\nZGVmZh==", "YWJj\nZGVmZ2=h", "Pj4 \n" + token[4:], "Pj4+\n_" + token[5:]} {
		if _, ok := tryDecodeBase64(invalid); ok {
			t.Errorf("accepted malformed wrapped token %q", invalid)
		}
	}
}

func TestExtractParamReassembly(t *testing.T) {
	const val = "x onerror=alert(1)>"
	token := base64.StdEncoding.EncodeToString([]byte(val))
	for _, loc := range []string{"query", "form"} {
		request := func(raw string) *http.Request {
			if loc == "form" {
				return extractRequest("application/x-www-form-urlencoded", raw)
			}
			r := extractRequest("", "")
			r.URL.RawQuery = raw
			return r
		}
		for _, plain := range []string{"<script>alert(1)</script>", "<script>", "<svg/>"} {
			wire := base64.StdEncoding.EncodeToString([]byte(plain))
			for _, raw := range []string{wire, url.QueryEscape(wire), strings.ReplaceAll(wire, "=", "%3d"), strings.ReplaceAll(wire, "==", "=%3D")} {
				requireView(t, request(raw), field{Location: loc, Value: plain, base64Decoded: true})
			}
		}
		for _, tc := range []struct {
			wire string
			b64  bool
		}{
			{token, true},
			{"\\u0078\\u0020onerror\\u003dalert(1)\\u003e", false},
			{url.QueryEscape(wire16(val, true, false)), false},
			{url.QueryEscape(wire16(val, false, true)), false},
			{"x+onerror=alert(1)%26gt%3B", false},
			{"ｘ　onerror＝alert(1)＞", false},
			{"x%20onerror=alert(1)+AD4-", false},
			{"x%20onerror=alert(1)%C0%BE", false},
		} {
			raw := "%3Cimg+src=" + tc.wire
			want := field{Location: loc, Value: "<img src=" + val, base64Decoded: tc.b64}
			requireView(t, request(raw), want)
			want.Value = "page=1&&" + want.Value + "&sort=title&"
			requireView(t, request("page=1&&"+raw+"&sort=title&"), want)
		}
		requireView(t, request("a=\\u0031&b="+token+"&c=3"), field{Location: loc, Value: "a=1&b=" + val + "&c=3", base64Decoded: true})
		requireView(t, request("1=\\u0031"), field{Location: loc, Value: "1=1"})
		requireView(t, request("a="+token), field{Location: loc, Name: "a", Value: token, canonical: true})
	}
}

func TestExtractShortUnits(t *testing.T) {
	for wire, want := range map[string]string{
		"\\u009\\u00a\\u00D": "\t\n\r", "\\u00a!": "\n!", "\\u000": "\x00",
		"\\u00af": "¯", "\\u00a0": "\u00a0", "\\u00z": "\\u00z", "%u009": "%u009",
	} {
		if got := unescapeUnits(wire); got != want {
			t.Errorf("%q = %q, want %q", wire, got, want)
		}
	}
}

func TestExtractQuotePlus(t *testing.T) {
	const want = "<img src=x onerror=alert(1)>"
	for _, raw := range []string{url.QueryEscape(want), "&lt;img+src=x+onerror=alert(1)&gt;"} {
		r := extractRequest("", "")
		r.Header.Set("X-Test", raw)
		r.Header.Set("Cookie", "theme=light; a="+raw)
		requireView(t, r, field{Location: "header", Name: "X-Test", Value: want})
		requireView(t, r, field{Location: "header", Name: "X-Test", Value: strings.ReplaceAll(want, " ", "+"), canonical: true})
		requireView(t, r, field{Location: "cookie", Name: "a", Value: want})
	}
	r := extractRequest("application/json", "{\"a\":\"a+b%20c\"}")
	r.URL.Path = "/a+b%20c"
	extract(r, func(f field) {
		if strings.Contains(f.Value, "a b c") {
			t.Errorf("literal plus lost: %+v", f)
		}
	})
	r = httptest.NewRequest("GET", "/api/books?q="+url.QueryEscape("C++ & Go"), nil)
	r.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)")
	r.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	r.Header.Set("Authorization", "Bearer abcdef0123456789")
	r.Header.Set("Cookie", "theme=light")
	r.Header.Set("X-Test", "C++ & Go")
	if got := New().Detect(site, r, "", nil); got.Action != "" {
		t.Errorf("benign headers: %+v", got)
	}
}

func TestExtractUploadText(t *testing.T) {
	for _, text := range []string{"hello", "中文\t\r\n<svg onload=alert(1)>", strings.Repeat("!", 4096) + "tail", "bad\x01byte", "bad\xffbyte", "bad\x7fbyte"} {
		var body bytes.Buffer
		m := multipart.NewWriter(&body)
		p, err := m.CreateFormFile("doc", "note.txt")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = io.WriteString(p, text); err != nil {
			t.Fatal(err)
		}
		if err = m.Close(); err != nil {
			t.Fatal(err)
		}
		r := extractRequest(m.FormDataContentType(), body.String())
		if strings.HasPrefix(text, "bad") {
			extract(r, func(f field) {
				if f.Location == "form" && f.Name == "doc" && strings.HasPrefix(f.Value, "bad") {
					t.Errorf("binary upload: %+v", f)
				}
			})
			continue
		}
		if requireView(t, r, field{Location: "form", Name: "doc", Value: text[:min(len(text), 4096)]}) {
			t.Error("upload allowed override")
		}
		if text == "hello" {
			if got := New().Detect(site, r, "", nil); got.Action != "" {
				t.Errorf("benign upload: %+v", got)
			}
		}
		if replayed, err := io.ReadAll(r.Body); err != nil || !bytes.Equal(replayed, body.Bytes()) {
			t.Error("upload replay changed")
		}
	}
}

func TestExtractSimplePairs(t *testing.T) {
	r := httptest.NewRequest("GET", "/api/books?page=1&sort=title", nil)
	extract(r, func(f field) {
		if f.Location == "query" && !f.canonical {
			t.Errorf("unexpected view: %+v", f)
		}
	})
	if n := testing.AllocsPerRun(100, func() { extract(r, func(field) {}) }); n != 0 {
		t.Errorf("simple pairs allocated %.1f times", n)
	}
}

func TestExtractBodyStatus(t *testing.T) {
	for _, tc := range []struct {
		name, media, data string
		want              extractStatus
	}{
		{"valid", "application/json", `{"q":1}`, extractStatus{complete: true}},
		{"missing type", "", "hello", extractStatus{}},
		{"invalid type", "bad", "hello", extractStatus{bodyMalformed: true}},
		{"broken type", "text/plain; invalid", "hello", extractStatus{bodyMalformed: true}},
		{"trailing JSON", "application/problem+json", "{}{}", extractStatus{bodyMalformed: true}},
		{"missing boundary", "multipart/form-data", "data", extractStatus{bodyMalformed: true}},
		{"truncated upload", "multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=file; filename=a\r\n\r\nhello", extractStatus{bodyMalformed: true}},
		{"valid upload", "multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=file; filename=a\r\n\r\nhello\r\n--b--\r\n", extractStatus{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := extractRequest(tc.media, tc.data)
			if got := extractWithStatus(r, func(field) {}, false); got != tc.want {
				t.Fatalf("status %+v, want %+v", got, tc.want)
			}
			if extract(r, func(field) {}) != tc.want.complete {
				t.Fatal("CRS override completeness differs from status")
			}
		})
	}
}
