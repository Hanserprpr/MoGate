package coraza

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"

	"mogate/internal/model"
)

func simpleDocumentForm(t *testing.T, value string) (string, string) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	if err := w.SetBoundary("EditForm087"); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteField("bodyText", value); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteField("revision", "2"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return w.FormDataContentType(), buf.String()
}

func TestDocumentPlainMultipart(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	target := site
	target.Engines.Semantic = true
	const summary = "SELECT shelf, amount AS stock FROM inventory WHERE amount > 2 ORDER BY shelf LIMIT 10"
	media, wire := simpleDocumentForm(t, summary)
	for _, body := range []string{wire, strings.TrimSuffix(wire, "\r\n")} {
		for _, accept := range []bool{false, true} {
			calls := 0
			a.SetDocumentVerifier(func(_ model.Site, view *http.Request, matches []DocumentMatch) bool {
				calls++
				want := []DocumentMatch{
					{ID: 942100, Key: "bodyText", Value: summary},
					{ID: 942360, Key: "bodyText", Value: summary},
				}
				if !slices.Equal(matches, want) {
					t.Fatal("missing or inconsistent document contributions")
				}
				if data, err := io.ReadAll(view.Body); err != nil || string(data) != body {
					t.Fatal("document verifier received different wire data")
				}
				return accept
			})
			r := documentRequest(media, body)
			got := a.Detect(target, r, client, nil)
			if calls != 1 || accept && got.Action != "" || !accept && got.Action != "block" {
				t.Fatalf("accept=%t calls=%d decision=%s %s", accept, calls, got.Action, got.RuleID)
			}
			if data, err := io.ReadAll(r.Body); err != nil || string(data) != body {
				t.Fatal("lost original request after review")
			}
		}
	}
}

func TestDocumentMultipartRequiresPlainParts(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	target := site
	target.Engines.Semantic = true
	a.SetDocumentVerifier(func(model.Site, *http.Request, []DocumentMatch) bool {
		t.Error("unexpected document review")
		return true
	})
	media, body := simpleDocumentForm(t, documentReport)
	const part = "name=\"revision\""
	replace := func(s string) string { return strings.Replace(body, part, s, 1) }
	for name, value := range map[string]string{
		"file":            replace(part + "; filename=\"note.txt\""),
		"extra header":    replace(part + "\r\nX-Label: Draft"),
		"part media type": replace(part + "\r\nContent-Type: text/plain"),
		"case alias":      replace("name=\"BodyText\""),
		"dotted name":     replace("name=\"draft.revision\""),
		"second document": strings.Replace(body, "\r\n2\r\n", "\r\n"+documentReport+"\r\n", 1),
		"preamble":        "Intro\r\n" + body,
		"epilogue":        body + "Final\r\n",
		"alternate views": strings.Replace(body, documentReport, "SELECT town, SUM(amount + surcharge) AS gross FROM parcels GROUP BY town", 1),
	} {
		t.Run(name, func(t *testing.T) {
			r := documentRequest(media, value)
			if v := a.Detect(target, r, client, nil); v.Action != "block" {
				t.Fatalf("unexpected decision %s", v.Action)
			}
		})
	}
}

func TestDocumentMultipartControlAndWireEvidence(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	tx := a.current.Load().rules.waf.NewTransaction()
	defer tx.Close()
	media, body := simpleDocumentForm(t, documentReport)
	r := documentRequest(media, body)
	tx.ProcessConnection(client, 12345, "192.0.2.1", 443)
	tx.ProcessURI(r.RequestURI, r.Method, r.Proto)
	tx.SetServerName(r.Host)
	tx.AddRequestHeader("Host", r.Host)
	for k := range r.Header {
		tx.AddRequestHeader(k, r.Header.Get(k))
	}
	if tx.ProcessRequestHeaders() != nil {
		t.Fatal("unexpected header interruption")
	}
	if in, n, err := tx.WriteRequestBody([]byte(body)); err != nil || in != nil || n != len(body) {
		t.Fatal("unexpected incomplete body", err)
	}
	if in, err := tx.ProcessRequestBody(); err != nil || in == nil || in.RuleID != 949110 {
		t.Fatal("expected phase 2 score", err)
	}
	v := tx.(interface {
		Variables() plugintypes.TransactionVariables
	}).Variables()
	rules := tx.MatchedRules()
	if len(documentMatches(tx.ID(), rules, v)) != 1 || !documentCarrier(media, []byte(body), v) {
		t.Fatal("missing original multipart evidence")
	}
	for i, m := range rules {
		if m.Rule().ID() == 922140 {
			missing := slices.Delete(slices.Clone(rules), i, i+1)
			duplicate := slices.Insert(slices.Clone(rules), i, m)
			if documentMatches(tx.ID(), missing, v) != nil || documentMatches(tx.ID(), duplicate, v) != nil {
				t.Fatal("accepted missing or duplicate multipart control")
			}
		}
	}
	other := strings.Replace(body, "\r\n2\r\n", "\r\n3\r\n", 1)
	if documentCarrier(media, []byte(other), v) || documentCarrier(media+"; charset=utf-8", []byte(body), v) {
		t.Fatal("accepted different body or extra parameter")
	}
	v.TX().Set("multipart_headers_content_counter", []string{"1"})
	if documentMatches(tx.ID(), rules, v) != nil {
		t.Fatal("accepted different header counter")
	}
}
