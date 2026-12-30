package coraza

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"

	"mogate/internal/engine/semantic"
	"mogate/internal/model"
)

type payloadRule struct {
	types.MatchedRule
	matches []types.MatchData
}

func (r payloadRule) MatchedDatas() []types.MatchData { return r.matches }

type payloadData struct {
	types.MatchData
	source              variables.RuleVariable
	key, value, capture string
}

func (d payloadData) Variable() variables.RuleVariable { return d.source }
func (d payloadData) Key() string                      { return d.key }
func (d payloadData) Value() string                    { return d.value }
func (d payloadData) Data() string                     { return d.capture }

func TestPayloadRedactionBeforeCapture(t *testing.T) {
	check := func(want, body string, matches ...types.MatchData) {
		t.Helper()
		if got := payload(payloadRule{matches: matches}, []byte(body)); got != want {
			t.Errorf("unexpected payload (redacted=%t, length=%d)", got == "[redacted]", len(got))
		}
	}
	plain := payloadData{source: variables.Args, key: "title", value: "monthly report",
		capture: "Matched Data: report found within ARGS:title"}
	check("report", "", plain)
	check("[redacted]", "", payloadData{source: variables.RequestHeaders, key: "X-Origin-Verify", value: "sample"})
	check("report", "", payloadData{}, plain)
	check("report", "<token>other</token>", plain)
	check("", "", payloadData{})
	check("weekly report", "", payloadData{source: variables.Args, value: "weekly report", capture: "Matched Data: fingerprint found within ARGS:title"})
	check("[redacted]", "", payloadData{source: variables.RequestCookies, key: "view", value: "monthly"})
	check("[redacted]", "", plain, payloadData{source: variables.ArgsPost, key: "api_key", value: "report"})
	for _, source := range []variables.RuleVariable{
		variables.Args, variables.ArgsPost, variables.ArgsGet, variables.ArgsPath,
		variables.RequestURI, variables.RequestURIRaw, variables.QueryString, variables.RequestLine,
		variables.RequestBody, variables.JSON, variables.XML, variables.RequestXML,
		variables.MultipartName, variables.MultipartPartHeaders, variables.RequestHeaders,
	} {
		d := plain
		d.source = source
		check("report", "", d)
		d.value += strings.Repeat(" ", 1024) + "AccessToken"
		check("[redacted]", "", d)
		check("[redacted]", "", plain, d)
	}
	check("[redacted]", "<draft credential=\"report\"/>", payloadData{source: variables.RequestXML, key: "//@*", value: "report"})
}

func TestReportPayloadPrivacyAndReplay(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	sem := semantic.New()
	a.SetFPVerifier(func(site model.Site, r *http.Request, ids []int) bool {
		return site.Engines.Semantic && sem.VerifyCorazaFP(r, ids)
	})
	a.SetDocumentVerifier(func(site model.Site, r *http.Request, m []DocumentMatch) bool {
		if len(m) == 0 {
			return false
		}
		if m[0].XML {
			return sem.VerifyCorazaXMLDocument(site, r, m[0].Key, m[0].Value)
		}
		return sem.VerifyCorazaDocument(site, r, m[0].Key, m[0].Value)
	})
	// With semantic review disabled, preserve a clean CRS excerpt. With
	// review enabled, a private report must still be blocked and redacted.
	for _, private := range []bool{false, true} {
		target := site
		report, field, want := documentReport, "title", documentReport
		if private {
			target.Engines.Semantic = true
			report = "SELECT area, COUNT(*) AS total FROM rentals WHERE day=:secret GROUP BY area"
			field, want = "token", "[redacted]"
		}
		media, multipart := simpleDocumentForm(t, report)
		for _, tc := range []struct{ name, media, body string }{
			{"query", "", ""},
			{"json", "application/json", `{"title":"` + report + `"}`},
			{"form", "application/x-www-form-urlencoded", "title=" + url.QueryEscape(report)},
			{"multipart", media, multipart},
			{"xml value", "application/xml", "<title>" + report + "</title>"},
			{"xml name", "application/xml", "<" + field + ">" + documentReport + "</" + field + ">"},
		} {
			var r *http.Request
			if tc.media == "" {
				r = query(report)
			} else {
				r = documentRequest(tc.media, tc.body)
			}
			uri := r.RequestURI
			v := a.Detect(target, r, client, nil)
			if v.Engine != "coraza" || v.Action != "block" || v.StatusCode != 403 || v.AttackType != "SQLi" ||
				v.RuleID != "942100" || v.RuleMsg == "" || v.MatchedPayload != want {
				t.Errorf("%s private=%t: unexpected %s/%s, redacted=%t", tc.name, private, v.Action, v.RuleID, v.MatchedPayload == "[redacted]")
			}
			b, err := io.ReadAll(r.Body)
			r.Body.Close()
			if err != nil || string(b) != tc.body || r.RequestURI != uri {
				t.Errorf("%s: request changed: %v", tc.name, err)
			}
		}
	}
}
