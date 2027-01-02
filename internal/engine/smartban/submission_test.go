package smartban

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"mogate/internal/engine/bodyinspect"
)

func capturedRequest(t *testing.T, method, path, body string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	var buf bodyinspect.Buffer
	if _, err := buf.Capture(r, 1<<20); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSubmissionWindowAndConcurrency(t *testing.T) {
	g, now := clocked()
	r := capturedRequest(t, "POST", "/submit", "same")
	v := strong
	v.RuleID = "test"
	v.MatchedPayload = "[redacted]"
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() { g.RecordRequest("s", ip, v, r) })
	}
	wg.Wait()
	k, _ := parse("s", ip)
	if len(g.Rows()) != 0 || len(g.pending[k].hits) != 1 {
		t.Fatal("concurrent retries scored more than once")
	}
	b := g.networks[k.network()].traffic[*now/minute%10]
	if b.total != 32 || b.bad != 1 {
		t.Fatal("network scoring", b)
	}
	*now += 5*minute - 1
	g.RecordRequest("s", "::ffff:"+ip, v, r)
	if hits := g.pending[k].hits; len(hits) != 1 || hits[0].at == *now {
		t.Fatal("retry refreshed first hit")
	}
	*now += 1
	g.RecordRequest("s", ip, v, r)
	if hits := g.pending[k].hits; len(hits) != 1 || hits[0].at != *now {
		t.Fatal("expired submission still suppressed")
	}
	g.RecordRequest("other", ip, v, r)
	g.RecordRequest("s", "192.0.2.9", v, r)
	if len(g.pending) != 3 {
		t.Fatal("site or IP shared score")
	}
	for _, other := range []*http.Request{
		capturedRequest(t, "POST", "/submit", "different"),
		capturedRequest(t, "POST", "/else", "same"),
		capturedRequest(t, "PUT", "/submit", "same"),
	} {
		g.RecordRequest("s", ip, v, other)
	}
	if g.Check("s", ip).Action != "" {
		t.Fatal("early ban")
	}
	v.RuleID = "different"
	g.RecordRequest("s", ip, v, r)
	if g.Check("s", ip).RuleID != "smart-ip" {
		t.Fatal("distinct evidence did not score")
	}
}

func TestSubmissionNeedsCompleteBody(t *testing.T) {
	r := capturedRequest(t, "POST", "/submit", "same")
	r.ContentLength++
	started := capturedRequest(t, "POST", "/submit", "same")
	started.Body.Read(make([]byte, 1))
	partial := httptest.NewRequest("POST", "/submit", strings.NewReader("partial"))
	partial.ContentLength = -1
	var buf bodyinspect.Buffer
	if _, err := buf.Capture(partial, 3); err != nil {
		t.Fatal(err)
	}
	for _, req := range []*http.Request{
		nil, r, started, partial,
		httptest.NewRequest("POST", "/submit", strings.NewReader("same")),
		capturedRequest(t, "POST", "/submit", ""),
		capturedRequest(t, "GET", "/submit", "same"),
	} {
		if submission(req, strong) != (submissionID{}) {
			t.Fatal("unexpected retry key")
		}
	}
}
