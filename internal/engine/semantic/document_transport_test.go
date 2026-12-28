package semantic

import (
	"encoding/json"
	"io"
	"net/url"
	"strings"
	"testing"

	"mogate/internal/model"
)

func TestDocumentLabelBoundaries(t *testing.T) {
	for _, value := range []string{"Répartition 2026", "月次一覧 — 施設", "地区別・売上", "2026-10-06T13:45:00.000Z", "12.50", strings.Repeat("é", 64)} {
		if !documentMetadata(value) {
			t.Errorf("expected plain metadata: %q", value)
		}
	}
	for _, value := range []string{"title\n", "年\u200b報", "密码\u202e", "ａ", "年.月", "day:code", "値--値",
		"report.doc", "june/2026", "a:12", "1.2.3", "x%20", "1..2", "name[]", "<ok>", "{{ .A }}",
		"token", "access key", "SECRET", "令牌 token",
		"東京＝三", "x&y", "标签:secret", "SGVsbG8gV29ybGQ=", strings.Repeat("é", 65)} {
		if documentMetadata(value) {
			t.Errorf("ambiguous metadata: %q", value)
		}
	}
}

func TestDocumentTransportProof(t *testing.T) {
	a := New()
	const ct = "application/xml"
	const query = "SELECT desk, room FROM desks WHERE floor > 2 AND floor < 9 ORDER BY room LIMIT 30"
	const msg = "您好，{{ .Member | title }}！"
	const reportXML = "<piece><row>SELECT desk, room FROM desks WHERE floor &gt; 2 AND floor &lt; 9 ORDER BY room LIMIT 30</row></piece>"
	const noteXML = "<piece><row>" + msg + "</row></piece>"
	jsonBody := func(v, other string) string {
		t.Helper()
		body, err := json.Marshal(map[string]string{"text": v, "caption": other, "created": "2025-03-16T12:30:05Z"})
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	check := func(tc sample, allow bool) {
		t.Helper()
		for _, dual := range []bool{false, true} {
			for _, full := range []bool{false, true} {
				var except func(string) bool
				if full {
					except = func(string) bool { return false }
				}
				target := site
				target.Engines.Coraza = dual
				req := tc.request()
				v := a.Detect(target, req, "", except)
				if allow && v.Action != "" || !allow && v.Action != "block" {
					t.Errorf("dual=%t full=%t %s %q want allow=%t got %+v", dual, full, tc.contentType, tc.body, allow, v)
				}
				b, err := io.ReadAll(req.Body)
				req.Body.Close()
				if err != nil || string(b) != tc.body {
					t.Fatal("changed body", err)
				}
			}
		}
	}
	for _, v := range []string{query, msg} {
		body := jsonBody(v, "月度报告 — 서울")
		check(jsonPost("/items", body), true)
		check(post("/items", "application/vnd.page+json; charset=utf-8", body), true)
		check(post("/items", "application/x-www-form-urlencoded", url.Values{"v": {v}, "text": {"Année 2025"}}.Encode()), true)
		for _, typ := range []string{"application/+json", "other/entry+json", "application/*+json", "application/vnd.page+json; charset=utf-7"} {
			check(post("/items", typ, body), false)
		}
		for _, other := range []string{"大阪\n北", "地区--北", "月 {{ 3 + 4 }}", "年\u200b別", "code:x", "A.场", "x/y", "SELECT rowname FROM counters"} {
			check(jsonPost("/items", jsonBody(v, other)), false)
		}
	}
	check(post("/draft", ct, reportXML), true)
	check(post("/draft", "text/xml", noteXML), true)
	for _, raw := range []string{
		"\u00a0" + reportXML, reportXML + "\u2009",
		strings.Replace(noteXML, "<row>", "\u2009<row>", 1),
		strings.Replace(noteXML, "<row>", "<row>\u00a0", 1),
		strings.Replace(reportXML, "&gt;", "&#62;", 1),
		strings.Replace(reportXML, "&lt;", "&amp;lt;", 1),
		strings.Replace(reportXML, "&gt;", "&GT;", 1),
		strings.Replace(reportXML, "&gt;", "<inner/>", 1),
		strings.ReplaceAll(noteXML, "row", "ｒow"),
		strings.Replace(noteXML, "{{", "｛｛", 1),
		strings.Replace(noteXML, "</row>", "</row><row>a</row>", 1),
		strings.Replace(noteXML, "您好", "您好 &lt;span&gt;", 1),
		strings.Replace(noteXML, "您好", "您好 &#32;", 1),
		strings.Replace(noteXML, "<row>", "<row a='1'>", 1),
	} {
		check(post("/draft", ct, raw), false)
	}
	dual := model.Site{Engines: model.Engines{Semantic: true, Coraza: true}}
	if a.VerifyCorazaDocument(dual, post("/draft", ct, reportXML).request(), "piece.row", query) {
		t.Fatal("XML cannot explain a CRS argument")
	}
}
