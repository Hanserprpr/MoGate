package semantic

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"mogate/internal/model"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

const (
	docReport  = "SELECT zone, SUM(hours) AS total FROM schedules GROUP BY zone"
	docDisplay = "Upcoming: {{ .Heading | title }}."
)

func TestDocumentWrite(t *testing.T) {
	a := New()
	for _, v := range []string{docReport, docDisplay, "提醒，{{ .Heading | upper }}！",
		"SELECT a.area, b.station FROM areas a JOIN stops b ON a.id=b.area_id",
		"SELECT aisle, shelf\nFROM stock WHERE quantity > 1 ORDER BY shelf LIMIT 20"} {
		raw, _ := json.Marshal(v)
		bodies := []sample{
			jsonPost("/v3/items", `{"name":"North Region","item":{"source":`+string(raw)+`},"version":3}`),
			form("/unrelated", v),
			post("/a", "multipart/form-data; boundary=MilkyTrack", "--MilkyTrack\r\nContent-Disposition: form-data; name=\"part\"\r\n\r\n"+v+"\r\n--MilkyTrack--\r\n"),
		}
		for i, body := range bodies {
			body.method = []string{"PATCH", "PUT", "POST"}[i]
			r := body.request()
			for range 2 {
				if got := a.Detect(site, r, "", nil); got.Action != "" {
					t.Errorf("%s %s %q: %+v", body.method, body.contentType, v, got)
				}
			}
			data, err := io.ReadAll(r.Body)
			if err != nil || string(data) != body.body {
				t.Fatal("body replay", err)
			}
			r.Body.Close()
		}
	}
}

func TestDocumentAmbiguity(t *testing.T) {
	a := New()
	const data = `{"row":{"code":"` + docReport + `"}}`
	const format = `{"note":"` + docDisplay + `"}`
	const encoded = "application/x-www-form-urlencoded"
	bound := editorTestSite("sql", "json", "/other")
	for _, tc := range []struct {
		name string
		req  sample
	}{
		{"query", search(docReport)}, {"query display", search(docDisplay)},
		{"query sibling", jsonPost("/one?x=2", data)}, {"header", get("/h").with("X-Body", docReport)},
		{"header conflict", jsonPost("/h", data).with("X-Other", docReport)},
		{"invalid path", jsonPost("/v/%41", data)},
		{"simple read", form("/page", "SELECT zone FROM schedules")},
		{"expression", form("/page", "{{ .Heading | title }}")},
		{"aggregate alone", form("/page", "SELECT MAX(price) FROM records")},
		{"leading words", form("/page", "other "+docReport)},
		{"trailing words", form("/page", docReport+" NOTE")},
		{"markup", form("/page", docDisplay+"<br>")},
		{"multiple", jsonPost("/k", `{"m":"`+docReport+`","n":"`+docDisplay+`"}`)},
		{"another signal", jsonPost("/k", `{"m":"`+docReport+`","n":"{{ 3 + 9 }}"}`)},
		{"repeated", jsonPost("/k", `{"x":"`+docReport+`","x":null}`)},
		{"nested repeated", jsonPost("/k", `{"row":{"code":"`+docReport+`"},"Row":false}`)},
		{"dotted", jsonPost("/k", `{"row.code":"`+docReport+`"}`)},
		{"non-string sibling key", jsonPost("/k", `{"x":"`+docReport+`","$ne":null}`)},
		{"encoded key", jsonPost("/k", `{"\u0078":"`+docReport+`"}`)},
		{"hidden escape", jsonPost("/k", strings.Replace(data, "SELECT", `\u0053ELECT`, 1))},
		{"root", jsonPost("/k", `"`+docReport+`"`)},
		{"indexed", jsonPost("/k", `{"parts":["`+docReport+`"]}`)},
		{"malformed", jsonPost("/k", data+"{}")},
		{"truncated", jsonPost("/k", strings.TrimSuffix(data, "}"))},
		{"duplicate form", post("/p", encoded, "value="+url.QueryEscape(docReport)+"&%56alue=1")},
		{"wrong charset", post("/p", encoded+"; charset=latin1", "v="+url.QueryEscape(docReport))},
		{"encoded", form("/p", base64.StdEncoding.EncodeToString([]byte(docReport)))},
		{"alternate", form("/p", url.PathEscape(docReport))},
		{"invisible", form("/p", docDisplay+"\u200b")},
		{"cookie", jsonPost("/p", format).with("Cookie", "x={{ 1 + 4 }}")},
		{"malformed multipart", post("/p", "multipart/form-data; boundary=milky", "--milky\r\nContent-Disposition: form-data; name=\"v\"\r\n\r\n"+docDisplay+"\r\n--milky--\r\ninvalid")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.req.request()
			v := a.Detect(site, r, "", nil)
			if v.Action != "block" {
				t.Errorf("unexplained: %+v", v)
			}
			data, err := io.ReadAll(r.Body)
			if err != nil || string(data) != tc.req.body {
				t.Fatal("replay", err)
			}
			r.Body.Close()
		})
	}
	if v := a.Detect(bound, jsonPost("/draft", data).request(), "", nil); v.Action != "block" {
		t.Fatal("explicit scope lost", v)
	}
	for _, change := range []string{"length", "unknown", "length-header", "content", "transfer", "duplicate", "method", "uri", "scanner", "admin", "trailer", "repeated", "oversized", "agent", "path"} {
		r := jsonPost("/piece", data).request()
		switch change {
		case "length":
			r.ContentLength++
		case "unknown":
			r.ContentLength = -1
		case "length-header":
			r.Header.Set("Content-Length", "0")
		case "content":
			r.Header.Set("Content-Encoding", "gzip")
		case "transfer":
			r.TransferEncoding = []string{"chunked"}
		case "duplicate":
			r.Header.Add("Content-Type", "application/json")
		case "method":
			r.Method = "GET"
		case "uri":
			r.RequestURI = "/else"
		case "scanner":
			r.Header.Set("User-Agent", "nikto")
		case "admin":
			r.Header.Set("X-Middleware-Subrequest", "1")
		case "trailer":
			r.Trailer = http.Header{"X-Tail": []string{"x"}}
		case "repeated":
			for range 65 {
				r.Header.Add("X-Item", "a")
			}
		case "oversized":
			r.Header.Set("X-Trace", strings.Repeat("a", documentBytes))
		case "agent":
			r.Header.Add("User-Agent", "Mozilla")
			r.Header.Add("User-Agent", "nikto")
		case "path":
			r.URL.Path = "/" + strings.Repeat("a", 2048)
			r.RequestURI = r.URL.Path
		}
		if v := a.Detect(site, r, "", nil); v.Action != "block" {
			t.Error(change, v)
		}
	}
}

func TestDocumentXMLNeedsOneTextNode(t *testing.T) {
	a := New()
	const ct = "application/xml"
	for _, value := range []string{docReport, docDisplay} {
		body := "<page><value>" + value + "</value></page>"
		r := post("/resource", ct, body).request()
		if v := a.Detect(site, r, "", nil); v.Action != "" {
			t.Errorf("plain chain: %+v", v)
		}
		data, err := io.ReadAll(r.Body)
		if err != nil || string(data) != body {
			t.Error("replay", err)
		}
		r.Body.Close()
		for _, other := range []string{
			"<page id='1'>" + value + "</page>",
			"<page>" + value + "<other>ok</other></page>",
			"<page>" + value + "<!-- .. --></page>",
			"<page><password>" + value + "</password></page>",
			"<page>" + value + "</page><other/>",
			"<page>" + value + "&#32;</page>",
		} {
			if v := a.Detect(site, post("/resource", ct, other).request(), "", nil); v.Action != "block" || v.MatchedPayload != "[redacted]" {
				t.Errorf("ambiguous XML: %+v", v)
			}
		}
	}
}

func TestDocumentVerifyBinding(t *testing.T) {
	a := New()
	const body = `{"top":{"part":"` + docReport + `"}}`
	dual := model.Site{Engines: model.Engines{Semantic: true, Coraza: true}}
	check := func(key, value string, target model.Site, want bool) {
		t.Helper()
		r := jsonPost("/draft", body).request()
		r.Header.Set("Content-Length", strconv.Itoa(len(body)))
		if got := a.VerifyCorazaDocument(target, r, key, value); got != want {
			t.Errorf("key %q: got %t want %t", key, got, want)
		}
		data, err := io.ReadAll(r.Body)
		if err != nil || string(data) != body {
			t.Error("replay", err)
		}
		r.Body.Close()
	}
	check("json.top.part", docReport, dual, true)
	observe := dual
	observe.Mode = "observe"
	check("json.top.part", docReport, observe, false)
	if v := a.Detect(observe, jsonPost("/draft", body).request(), "", nil); v.RuleID != "sem-sqli-select" {
		t.Fatalf("lost site observation: %+v", v)
	}
	check("json.top.part", docReport+" ", dual, false)
	check("json.top.other", docReport, dual, false)
	check("json.part", docReport, dual, false)
	check("", docReport, dual, false)
	check("json.top.part", docReport, site, false)
	bound := editorTestSite("sql", "json", "/top/part")
	bound.Engines = dual.Engines
	check("json.top.part", docReport, bound, true)
	bound.SemanticEditors[0].Path = "/unrelated"
	check("json.top.part", docReport, bound, false)
	for _, change := range []string{"disabled", "review", "observe", "sqli", "xss", "cmdi"} {
		c := model.DefaultSemanticConfig()
		switch change {
		case "disabled":
			c.Enabled = false
		case "review":
			c.VerifyCorazaFP = false
		case "observe":
			c.Mode = "observe"
		case "sqli":
			c.SQLi = false
		case "xss":
			c.XSS = false
		case "cmdi":
			c.CmdI = false
		}
		if err := a.Reload(c); err != nil {
			t.Fatal(err)
		}
		check("json.top.part", docReport, dual, false)
		if change == "observe" {
			if v := a.Detect(site, jsonPost("/draft", body).request(), "", nil); v.Action != "observe" {
				t.Errorf("lost observation: %+v", v)
			}
		}
	}
}

// A non-nil exception predicate that never exempts anything forces the
// independent full review. It must agree with replaying only field binding.
func TestDocumentReviewAgreement(t *testing.T) {
	a := New()
	for _, value := range []string{docReport, docDisplay, "更新，{{ .Caption | title }}！"} {
		for _, neighbor := range []string{"draft", value, "SELECT keyname FROM things", "{{ .Caption | title }}",
			"{{ 21 + 3 }}", "<b onfocus=''>ok</b>", "archived", "4", "0", "yesterday",
			base64.StdEncoding.EncodeToString([]byte("{{ 5 * 7 }}"))} {
			for _, body := range []string{
				`{"primary":` + strconv.Quote(value) + `,"label":` + strconv.Quote(neighbor) + `}`,
				`{"label":` + strconv.Quote(neighbor) + `,"primary":` + strconv.Quote(value) + `}`,
			} {
				for _, tc := range []sample{
					jsonPost("/drawing", body),
					post("/piece", "application/x-www-form-urlencoded", url.Values{"page": {value}, "tag": {neighbor}}.Encode()),
				} {
					for _, dual := range []bool{false, true} {
						target := site
						target.Engines.Coraza = dual
						result := func(except func(string) bool) model.Verdict {
							t.Helper()
							r := tc.request()
							got := a.Detect(target, r, "", except)
							data, err := io.ReadAll(r.Body)
							r.Body.Close()
							if err != nil || string(data) != tc.body {
								t.Fatal("request changed")
							}
							return got
						}
						if got, want := result(nil), result(func(string) bool { return false }); got != want {
							t.Fatalf("document verdict changed: %s %s %q %q", tc.path, tc.method, got.RuleID, want.RuleID)
						}
					}
				}
			}
		}
	}
}
