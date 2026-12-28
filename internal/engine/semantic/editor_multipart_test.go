package semantic

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http/httptest"
	"strings"
	"testing"

	"mogate/internal/model"
)

func TestUnambiguousMultipart(t *testing.T) {
	const marker = "--mo\r\n"
	const field = "Content-Disposition: form-data; name=\"note\"\r\n"
	const text = "Content-Type: text/plain; charset=UTF-8\r\n"
	const end = "\r\n--mo--\r\n"
	const simple = marker + field + "\r\nvalue" + end
	for _, raw := range []string{
		simple,
		strings.TrimSuffix(simple, "\r\n"),
		marker + field + "\r\n" + end,
		marker + text + field + "\r\nline 1\nline 2\r\n" + end,
		marker + "content-disposition:\tFORM-DATA; NAME=Note\r\n\r\nvalue" + end,
		marker + field + "Content-Type: text/plain; charset=\"utf-8\"\r\n\r\n文档" + end,
		marker + field + "\r\nvalue\r\n" + marker + "Content-Disposition: form-data; name=other\r\n\r\nmore" + end,
	} {
		if !unambiguousMultipart([]byte(raw), "mo") {
			t.Errorf("ordinary multipart rejected: %q", raw)
		}
	}
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	if err := w.WriteField("note", "document"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if !unambiguousMultipart(buf.Bytes(), w.Boundary()) {
		t.Fatal("standard writer rejected")
	}
	for _, boundary := range []string{"", "a\nb", strings.Repeat("b", 71)} {
		if unambiguousMultipart([]byte(strings.ReplaceAll(simple, "--mo", "--"+boundary)), boundary) {
			t.Errorf("invalid boundary accepted: %q", boundary)
		}
	}
	for name, raw := range map[string]string{
		"empty":               "--mo--\r\n",
		"missing close":       strings.TrimSuffix(simple, end),
		"damaged close":       strings.TrimSuffix(simple, end) + "\r\n--mo-\r\n",
		"wrong boundary":      strings.Replace(simple, "--mo", "--other", 1),
		"apparent delimiter":  strings.Replace(simple, "value", "--mo--", 1),
		"mixed newlines":      strings.Replace(simple, "value", "part\n--mo", 1),
		"preamble":            "before\r\n" + simple,
		"epilogue":            simple + "after",
		"LF":                  strings.ReplaceAll(simple, "\r\n", "\n"),
		"folded header":       strings.Replace(simple, "; name", ";\r\n name", 1),
		"duplicate name":      marker + field + "\r\nx\r\n" + simple,
		"case alias":          marker + strings.Replace(field, "note", "NOTE", 1) + "\r\nx\r\n" + simple,
		"duplicate parameter": strings.Replace(simple, "name=", "name=note; name=", 1),
		"extended parameter":  strings.Replace(simple, "name=", "name*=utf-8''note; name=", 1),
		"duplicate media":     marker + field + text + text + "\r\nx" + end,
		"file":                strings.Replace(simple, "name=", "filename=report; name=", 1),
		"empty name":          strings.Replace(simple, "note", "", 1),
		"oversized name":      strings.Replace(simple, "note", strings.Repeat("n", 129), 1),
		"non-ASCII header":    strings.Replace(simple, "Disposition", "Diſposition", 1),
		"invalid text":        strings.Replace(simple, "value", "\xff", 1),
		"nul":                 strings.Replace(simple, "value", "\x00", 1),
		"large":               strings.Replace(simple, "value", strings.Repeat("a", editorEnvelopeLimit), 1),
	} {
		if unambiguousMultipart([]byte(raw), "mo") {
			t.Errorf("%s accepted", name)
		}
	}
}

func BenchmarkMultipartEditorPrecheck(b *testing.B) {
	raw := []byte("--mo\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nSELECT display_name FROM contacts\r\n--mo--\r\n")
	b.ReportAllocs()
	for b.Loop() {
		if !unambiguousMultipart(raw, "mo") {
			b.Fatal("ordinary multipart rejected")
		}
	}
}

func TestMultipartEditorProofAndReplay(t *testing.T) {
	const prefix = "--mo\r\nContent-Disposition: form-data; name=\"note\"\r\n"
	const value = "SELECT display_name FROM contacts"
	const suffix = "\r\n--mo--\r\n"
	a := New()
	cfg := site
	cfg.SemanticEditors = []model.SemanticEditor{{Method: "POST", Path: "/report", Source: "multipart", Field: "note", Language: "sql"}}
	for _, header := range []string{
		"", "Content-Disposition: form-data; name=\"other\"",
		"Content-Encoding: identity", "Content-Transfer-Encoding: quoted-printable",
		"Content-Type: text/plain; charset=iso-8859-1", "Content-Type: application/octet-stream",
	} {
		body := prefix
		if header != "" {
			body += header + "\r\n"
		}
		wire := value
		if strings.Contains(header, "quoted-printable") {
			wire = strings.ReplaceAll(wire, " ", "=20")
		}
		body += "\r\n" + wire + suffix
		r := httptest.NewRequest("POST", "/report", strings.NewReader(body))
		r.Header.Set("Content-Type", "multipart/form-data; boundary=mo")
		ordinary := a.Detect(site, r, "", nil)
		if ordinary.RuleID != "sem-sqli-select" {
			t.Fatalf("missing ordinary signal for %q: %q", header, ordinary.RuleID)
		}
		got := a.Detect(cfg, r, "", nil)
		if header == "" && got.RuleID != "" || header != "" && got.RuleID != ordinary.RuleID {
			t.Errorf("incorrect editor binding for %q: %q", header, got.RuleID)
		}
		if data, err := io.ReadAll(r.Body); err != nil || string(data) != body {
			t.Fatalf("body changed for %q: %v", header, err)
		}
	}
}
