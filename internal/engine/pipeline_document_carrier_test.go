package engine

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"mogate/internal/model"
)

func TestDocumentPipelineMultipart(t *testing.T) {
	const report = "SELECT area, COUNT(*) AS total FROM rentals GROUP BY area"
	const path = "/collections/26"
	var buf bytes.Buffer
	writer := multipart.NewWriter(&buf)
	if err := writer.SetBoundary("MoGate-Test-Collection"); err != nil {
		t.Fatal(err)
	}
	for _, v := range [][2]string{{"number", "20"}, {"entry", report}, {"title", "Monthly rentals"}} {
		if err := writer.WriteField(v[0], v[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	plain := buf.String()
	site := model.Site{ID: "creator", Mode: "protect", Engines: model.Engines{Semantic: true, Coraza: true}}
	policy := model.Policy{Sites: []model.Site{site}, Semantic: model.DefaultSemanticConfig(), Coraza: model.CorazaConfig{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5}}
	p := New()
	defer p.Close()
	reload := func() {
		t.Helper()
		if err := p.Reload(policy); err != nil {
			t.Fatal(err)
		}
	}
	check := func(label string, target model.Site, uri, raw string, ok bool) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, uri, strings.NewReader(raw))
		req.Host = "writing.test"
		req.Header.Set("Content-Type", writer.FormDataContentType())
		req.Header.Set("Content-Length", strconv.Itoa(len(raw)))
		req.Header.Set("Accept", "*/*")
		req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/134.0")
		got := p.Inspect(target, req, "192.0.2.6")
		body, err := io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil || string(body) != raw || req.URL.RequestURI() != uri || req.ContentLength != int64(len(raw)) {
			t.Errorf("%s: request not replayable: %v", label, err)
		}
		if ok && got.Action != "" || !ok && (got.Action != "block" || got.Engine != "coraza") {
			t.Errorf("%s: want allow=%t, got %+v", label, ok, got)
		}
	}
	reload()
	check("unconfigured", site, path, plain, true)
	check("no final CRLF", site, path, strings.TrimSuffix(plain, "\r\n"), true)
	check("query", site, path+"?v=1", plain, false)
	for _, tc := range []struct{ name, old, new string }{
		{"same key", `name="title"`, `name="entry"`},
		{"same folded key", `name="number"`, `name="ENTRY"`},
		{"filename", `name="title"`, `name="title"; filename="a.txt"`},
		{"extra header", `name="title"`, "name=\"title\"\r\nContent-Type: text/plain"},
		{"second signal", "Monthly rentals", "{{ 4 + 6 }}"},
		{"same content twice", "Monthly rentals", report},
		{"another class", "Monthly rentals", "<script>3</script>"},
		{"malformed close", "--MoGate-Test-Collection--", "--MoGate-Test-Collection--\r\nextra"},
	} {
		check(tc.name, site, path, strings.Replace(plain, tc.old, tc.new, 1), false)
	}
	disabled := site
	disabled.Engines.Semantic = false
	check("CRS only", disabled, path, plain, false)
	narrowed := site
	narrowed.SemanticEditors = []model.SemanticEditor{{Method: "POST", Path: path, Source: "multipart", Field: "other", Language: "sql"}}
	check("different binding", narrowed, path, plain, false)
	narrowed.SemanticEditors[0].Field = "entry"
	check("exact binding", narrowed, path, plain, true)
	policy.Semantic.Mode = "observe"
	reload()
	check("observe", site, path, plain, false)
	policy.Semantic.Mode = "block"
	policy.Semantic.VerifyCorazaFP = false
	reload()
	check("review disabled", site, path, plain, false)
	policy.Semantic.VerifyCorazaFP = true
	policy.Coraza.ParanoiaLevel = 2
	reload()
	check("higher paranoia", site, path, plain, false)
}

func TestDocumentPipelineXML(t *testing.T) {
	const path = "/reports/4"
	const report = "SELECT depot, COUNT(*) AS orders FROM transfers GROUP BY depot"
	const page = "<sheet><entry>" + report + "</entry></sheet>"
	site := model.Site{ID: "sheet", Mode: "protect", Engines: model.Engines{Semantic: true, Coraza: true}}
	policy := model.Policy{Sites: []model.Site{site}, Semantic: model.DefaultSemanticConfig(), Coraza: model.CorazaConfig{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5}}
	p := New()
	defer p.Close()
	reload := func() {
		t.Helper()
		if err := p.Reload(policy); err != nil {
			t.Fatal(err)
		}
	}
	check := func(label string, target model.Site, uri, body string, allow bool) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, uri, strings.NewReader(body))
		r.Host = "sheets.test"
		r.Header.Set("Content-Type", "application/xml")
		r.Header.Set("Accept", "*/*")
		r.Header.Set("Content-Length", strconv.Itoa(len(body)))
		r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/134.0")
		v := p.Inspect(target, r, "192.0.2.44")
		got, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil || string(got) != body || r.URL.RequestURI() != uri {
			t.Errorf("%s: request changed", label)
		}
		if allow && v.Action != "" || !allow && (v.Action != "block" || v.StatusCode != http.StatusForbidden) {
			t.Errorf("%s allow=%t: %+v", label, allow, v)
		}
	}
	reload()
	check("unconfigured", site, path, page, true)
	check("outside document", site, path+"?sort=1", page, false)
	for _, tc := range []struct{ name, body string }{
		{"sibling", strings.Replace(page, "</sheet>", "<count>2</count></sheet>", 1)},
		{"extra expression", strings.Replace(page, "</sheet>", "<extra>{{ 7 + 8 }}</extra></sheet>", 1)},
		{"attribute", strings.Replace(page, "<entry>", "<entry n=\"7\">", 1)},
		{"element ambiguity", strings.Replace(page, "<sheet>", "<sheet > ", 1)},
		{"text trim", strings.Replace(page, report, " "+report, 1)},
		{"comment", strings.Replace(page, "<entry>", "<!-- layout --><entry>", 1)},
		{"different node", strings.ReplaceAll(page, "entry", "password")},
		{"noncanonical", strings.Replace(page, "SELECT ", "SELECT&#32;", 1)},
		{"fragment", strings.Replace(page, report, "SELECT desk FROM chairs", 1)},
	} {
		check(tc.name, site, path, tc.body, false)
	}
	scoped := site
	scoped.SemanticEditors = []model.SemanticEditor{{Method: "POST", Path: path, Field: "/sheet/entry", Language: "sql", Source: "xml"}}
	check("scope", scoped, path, page, true)
	scoped.SemanticEditors[0].Field = "/other/entry"
	check("different binding", scoped, path, page, false)
	off := site
	off.Engines.Semantic = false
	check("CRS only", off, path, page, false)
	policy.Semantic.Mode = "observe"
	reload()
	check("observe", site, path, page, false)
	policy.Semantic.Mode = "block"
	policy.Coraza.ParanoiaLevel = 2
	reload()
	check("PL2", site, path, page, false)
}
