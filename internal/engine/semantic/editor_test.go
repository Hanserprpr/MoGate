package semantic

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"mogate/internal/model"
)

func editorTestSite(lang, source, key string) model.Site {
	method := "POST"
	if source == "query" {
		method = "GET"
	}
	return model.Site{Engines: model.Engines{Semantic: true}, SemanticEditors: []model.SemanticEditor{{
		Method: method, Path: "/draft", Source: source, Field: key, Language: lang,
	}}}
}

func TestEditorRequiresExactRequestAndEvidence(t *testing.T) {
	const text = "SELECT name FROM records"
	const title = "{{ .Row.Name | upper }}"
	const xmlType = "application/xml"
	const media = "application/x-www-form-urlencoded"
	const body = "content=SELECT+name+FROM+records"
	const doc = `{"blocks":[{"text":"SELECT name FROM records"}]}`
	const tmpl = `{"blocks":[{"text":"{{ .Row.Name | upper }}"}]}`
	const sqlID = "sem-sqli-select"
	const tmplID = "sem-ssti"
	j := editorTestSite("sql", "json", "/blocks/0/text")
	f := editorTestSite("sql", "form", "content")
	q := editorTestSite("sql", "query", "content")
	x := editorTestSite("sql", "xml", "/note/body")
	e := editorTestSite("template", "json", "/blocks/0/text")
	a := New()
	for _, tc := range []struct {
		name string
		site model.Site
		req  sample
		rule string
	}{
		{"default", site, jsonPost("/draft", doc), sqlID},
		{"default template", site, jsonPost("/draft", tmpl), tmplID},
		{"nested", j, jsonPost("/draft", doc), ""},
		{"nested template", e, jsonPost("/draft", tmpl), ""},
		{"language", j, jsonPost("/draft", tmpl), tmplID},
		{"query", q, get("/draft?" + body), ""},
		{"form", f, form("/draft", text), ""},
		{"xml", x, post("/draft", xmlType, "<note><body>"+text+"</body></note>"), ""},
		{"sql parentheses in XML", x, post("/draft", xmlType, "<note><body>(SELECT 2 AS n) AS r</body></note>"), ""},
		{"escaped quotes", editorTestSite("template", "xml", "/view/body"), post("/draft", xmlType, "<view><body>{{ &#39;draft&#39; | upper }}</body></view>"), ""},
		{"path", j, jsonPost("/drafts", doc), sqlID},
		{"path suffix", j, jsonPost("/draft/", doc), sqlID},
		{"escaped path", j, jsonPost("/%64raft", doc), sqlID},
		{"method", q, post("/draft?"+body, media, "v=123"), sqlID},
		{"source", j, form("/draft", text), sqlID},
		{"header opt in", site, jsonPost("/draft", doc).with("X-Editor", "sql"), sqlID},
		{"key", j, jsonPost("/draft", `{"blocks":[{"other":"SELECT name FROM records"}]}`), sqlID},
		{"index", j, jsonPost("/draft", `{"blocks":[null,{"text":"SELECT name FROM records"}]}`), sqlID},
		{"slash in key", j, jsonPost("/draft", `{"blocks/0/text":"SELECT name FROM records"}`), sqlID},
		{"duplicate", j, jsonPost("/draft", `{"blocks":[{"text":"SELECT name FROM records","text":null}]}`), sqlID},
		{"duplicate ancestor", j, jsonPost("/draft", `{"blocks":0,"blocks":[{"text":"SELECT name FROM records"}]}`), sqlID},
		{"duplicate query", q, get("/draft?" + body + "&con%74ent=other"), sqlID},
		{"duplicate form", f, post("/draft", media, body+"&CONTENT=3"), sqlID},
		{"wrong charset", f, post("/draft", media+"; charset=iso-8859-1", body), sqlID},
		{"ambiguous media", f, post("/draft", media+"; charset=utf-8; charset=utf-8", body), sqlID},
		{"extra option", f, post("/draft", media+"; name=test", body), sqlID},
		{"ambiguous form", f, post("/draft", media, body+"&n=x;y"), sqlID},
		{"ambiguous query", q, get("/draft?" + body + "&n=x;y"), sqlID},
		{"too large", f, post("/draft", media, body+"&label="+strings.Repeat("a", editorEnvelopeLimit)), sqlID},
		{"other value", j, jsonPost("/draft", `{"blocks":[{"text":"SELECT name FROM records"}],"proof":"{{ 12 * 3 }}"}`), tmplID},
		{"other header", e, jsonPost("/draft", tmpl).with("X-Caption", title), tmplID},
		{"other SQL", j, jsonPost("/draft", `{"blocks":[{"text":"SELECT name FROM records"}],"subject":"SELECT name FROM records"}`), sqlID},
		{"mixed content", x, post("/draft", xmlType, "<note><body>"+text+"</body><next>ok</next></note>"), sqlID},
		{"attribute", x, post("/draft", xmlType, "<note><body id=\"4\">"+text+"</body></note>"), sqlID},
		{"selector case", e, jsonPost("/draft", `{"Blocks":[{"text":"{{ .Row.Name | upper }}"}]}`), tmplID},
		{"trailing JSON", j, jsonPost("/draft", doc+"{}"), sqlID},
		{"extra decode", f, form("/draft", url.PathEscape(text)), sqlID},
		{"encoded", f, form("/draft", base64.StdEncoding.EncodeToString([]byte(text))), sqlID},
		{"risk template", e, jsonPost("/draft", `{"blocks":[{"text":"{{ .Row.Name | upper }} {{ 8 * 6 }}"}]}`), tmplID},
		{"risk SQL", f, form("/draft", "SELECT name FROM records UNION SELECT 4"), "sem-sqli-union"},
		{"other language", f, form("/draft", title), tmplID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.req.request()
			for range 2 {
				v := a.Detect(tc.site, r, "", nil)
				if v.RuleID != tc.rule || (tc.rule != "" && v.Action != "block") || (tc.rule == "" && v.Action != "") {
					t.Fatalf("want %q, got %+v", tc.rule, v)
				}
			}
			got, err := io.ReadAll(r.Body)
			if err != nil || string(got) != tc.req.body {
				t.Fatal("changed body", err)
			}
			r.Body.Close()
		})
	}
}

func TestEditorScopeInvalidationAndMode(t *testing.T) {
	const path = "/draft"
	a := New()
	cfg := a.Config()
	cfg.Mode = "observe"
	if err := a.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	s := editorTestSite("sql", "json", "/data/query")
	s.SemanticEditors = append(s.SemanticEditors, editorTestSite("template", "json", "/data/title").SemanticEditors[0])
	body := `{"data":{"query":"SELECT area FROM regions","title":"{{ .Caption | title }}"}}`
	if v := a.Detect(s, jsonPost(path, body).request(), "", nil); v.Action != "" {
		t.Fatalf("two verified fields: %+v", v)
	}
	for _, change := range []string{"URI", "length", "encoding", "type"} {
		r := jsonPost(path, body).request()
		switch change {
		case "URI":
			r.RequestURI = "/another"
		case "length":
			r.ContentLength++
		case "encoding":
			r.Header.Set("Content-Encoding", "gzip")
		case "type":
			r.Header.Add("Content-Type", "application/json")
		}
		if v := a.Detect(s, r, "", nil); v.Action != "observe" {
			t.Errorf("%s: %+v", change, v)
		}
	}
	mixed := jsonPost(path, strings.TrimSuffix(body, "}")+`,"credentials":{"label":"{{ 6 * 8 }}"}}`)
	v := a.Detect(s, mixed.request(), "", nil)
	if v.Action != "observe" || v.RuleID != "sem-ssti" || v.MatchedPayload != "[redacted]" {
		t.Fatalf("private sibling: %+v", v)
	}
	if v := a.Detect(s, mixed.request(), "", func(id string) bool { return id == "sem-ssti" }); v.Action != "" {
		t.Fatalf("exception: %+v", v)
	}
	if a.VerifyCorazaFP(jsonPost(path, body).request(), []int{942100}) {
		t.Fatal("editor proof must not authorize a CRS override")
	}
}

func TestPowerShellPrefilter(t *testing.T) {
	for _, head := range []string{"", " (", "row()", ";", "extra ", "AA", "a.b."} {
		for _, word := range []string{"iex", "IEX", "Invoke-WebRequest", "invoke-expression", "downloadstring", "downloadſtrinG", "new-object Net.WebClient", "COUNT", "AVG", "max"} {
			for _, tail := range []string{"", "(", "  (", "\f(", "\t(", "\n(", "\r("} {
				raw := head + word + tail
				if powerShellCall.MatchString(raw) && !powerShellCandidate(raw) {
					t.Errorf("lost match for %q", raw)
				}
			}
		}
	}
}

func TestSensitiveSegmentMatchesOriginalBoundaries(t *testing.T) {
	original := regexp.MustCompile(strings.Replace(sensitivePath.String(), "(?i)^", "(?i)(?:^|/)", 1))
	for _, prefix := range []string{"", "/", "//", "/v1/team/", "/a//", "/previous", "/Å/"} {
		for _, name := range []string{"pma", ".HG", "foo", "web.config.bak", "manager/html", "actuator/loggers", ".env.prod", ".ssh/config", "etc/passwd", "not-pma", "a/config.php", "id_rsa", "application.yaml"} {
			for _, suffix := range []string{"", "/", "/x", "-more", "aa"} {
				path := prefix + name + suffix
				if sensitiveSegment(path) != original.MatchString(path) {
					t.Errorf("path %q", path)
				}
			}
		}
	}
}

func BenchmarkEditorFields(b *testing.B) {
	const expression = "SELECT region, SUM(total) AS amount FROM entries GROUP BY region"
	data, _ := json.Marshal(map[string]any{"doc": []string{expression}})
	for _, tc := range []struct {
		name string
		site model.Site
	}{
		{"default", site},
		{"other_route", editorTestSite("sql", "json", "/doc/0")},
		{"configured", editorTestSite("sql", "json", "/doc/0")},
	} {
		b.Run(tc.name, func(b *testing.B) {
			path := "/draft"
			if tc.name == "other_route" {
				path = "/draft-archive"
			}
			r := jsonPost(path, string(data)).request()
			a := New()
			b.ReportAllocs()
			for b.Loop() {
				r.Body = io.NopCloser(strings.NewReader(string(data)))
				a.Detect(tc.site, r, "", nil)
			}
		})
	}
}
