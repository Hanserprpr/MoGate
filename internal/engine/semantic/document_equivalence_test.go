package semantic

import (
	"encoding/json"
	"io"
	"net/url"
	"testing"

	"mogate/internal/model"
)

func TestEditorReplayKeepsRequestConfig(t *testing.T) {
	a := New()
	bound := editorTestSite("sql", "json", "/text")
	const body = `{"text":"SELECT name FROM records","text":"revision"}`
	req := jsonPost("/draft", body).request()
	defer func() { req.Body.Close() }()
	// Switch policies while the first occurrence is being inspected.
	// Its duplicate invalidates the binding and requires an ordinary scan.
	changed := false
	result := a.Detect(bound, req, "", func(id string) bool {
		if id == "sem-sqli-select" && !changed {
			changed = true
			config := a.Config()
			config.Enabled = false
			if err := a.Reload(config); err != nil {
				t.Fatal(err)
			}
		}
		return false
	})
	if !changed || result.RuleID != "sem-sqli-select" || result.Action != "block" {
		t.Fatalf("replayed with a different configuration: %v", result)
	}
	if next := a.Detect(bound, req, "", nil); next.Action != "" {
		t.Fatal("next inspection did not see the reload")
	}
	if got, err := io.ReadAll(req.Body); err != nil || string(got) != body {
		t.Fatal("request body changed during replay", err)
	}
}

// An optimization may reuse an ordinary scan only if it agrees with a
// complete review of the same bytes. Vary surrounding metadata independently
// of the document, including cases where the original finding changes.
func FuzzDocumentReviewAgreement(f *testing.F) {
	for _, doc := range []string{docReport, docDisplay,
		"SELECT hall, COUNT(*) AS n FROM seats GROUP BY hall HAVING n > 2",
		"Seats available: {{ .row.count | upper }}."} {
		f.Add(doc, "draft", "first reading", false)
		f.Add(doc, "版本 2", "", true)
		f.Add(doc, "draft", "{{ 8 + 3 }}", true)
	}
	f.Fuzz(func(t *testing.T, doc, label, note string, formBody bool) {
		if len(doc) > 4096 || len(label) > 256 || len(note) > 256 {
			return
		}
		var input sample
		if formBody {
			data := url.Values{"text": {doc}, "label": {label}}
			input = post("/record", "application/x-www-form-urlencoded", data.Encode())
		} else {
			data, err := json.Marshal(map[string]string{"text": doc, "label": label})
			if err != nil {
				t.Fatal(err)
			}
			input = jsonPost("/record", string(data))
		}
		req := input.with("X-Note", note).request()
		defer func() { req.Body.Close() }()
		prior := scan{cfg: model.DefaultSemanticConfig()}
		status := prior.inspectFields(req, false, false, nil)
		if status.complete && !prior.redact && prior.best.Score != 0 {
			id, value := prior.best.RuleID, prior.best.MatchedPayload
			fast := reviewDocument(req, id, value, documentTarget{}, nil, &prior)
			full := reviewDocument(req, id, value, documentTarget{}, nil, nil)
			if fast != full {
				t.Fatalf("%s review mismatch: reused=%t full=%t", id, fast, full)
			}
		}
		body, err := io.ReadAll(req.Body)
		if err != nil || string(body) != input.body {
			t.Fatal("review changed the request body", err)
		}
	})
}
