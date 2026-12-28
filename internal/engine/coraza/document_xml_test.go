package coraza

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"

	"mogate/internal/model"
)

const xmlListReport = "SELECT shelf, amount AS stock FROM inventory WHERE count_now > 2 ORDER BY shelf LIMIT 10"

func TestDocumentXMLAttribution(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	target := site
	target.Engines.Semantic = true
	for _, tc := range []struct {
		body, path, text string
		ids              []int
	}{
		{"<article>" + documentReport + "</article>", "/article", documentReport, []int{942100}},
		{"<piece><Row_2>" + xmlListReport + "</Row_2></piece>", "/piece/Row_2", xmlListReport, []int{942100, 942360}},
		{"<a><b><c><d><e><f>" + documentReport + "</f></e></d></c></b></a>", "/a/b/c/d/e/f", documentReport, []int{942100}},
	} {
		for _, accept := range []bool{false, true} {
			calls := 0
			a.SetDocumentVerifier(func(_ model.Site, view *http.Request, matches []DocumentMatch) bool {
				calls++
				if len(matches) != len(tc.ids) {
					t.Fatal("missing XML contributions")
				}
				for i, m := range matches {
					if !m.XML || m.ID != tc.ids[i] || m.Key != tc.path || m.Value != tc.text {
						t.Fatal("incorrect XML source, path or original node value")
					}
				}
				if data, err := io.ReadAll(view.Body); err != nil || string(data) != tc.body {
					t.Fatal("changed XML in verifier")
				}
				return accept
			})
			r := documentRequest("application/xml", tc.body)
			got := a.Detect(target, r, client, nil)
			if calls != 1 || accept && got.Action != "" || !accept && got.Action != "block" {
				t.Fatalf("path=%s accept=%t calls=%d decision=%s %s", tc.path, accept, calls, got.Action, got.RuleID)
			}
			if data, err := io.ReadAll(r.Body); err != nil || string(data) != tc.body {
				t.Fatal("lost XML replay")
			}
		}
	}
}

func TestDocumentXMLRequiresExactBytes(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	target := site
	target.Engines.Semantic = true
	a.SetDocumentVerifier(func(model.Site, *http.Request, []DocumentMatch) bool {
		t.Error("unexpected XML review")
		return true
	})
	const body = "<article>" + xmlListReport + "</article>"
	for name, raw := range map[string]string{
		"attribute":     "<article kind=\"draft\">" + xmlListReport + "</article>",
		"namespace":     "<article xmlns=\"urn:example\">" + xmlListReport + "</article>",
		"declaration":   "<?xml version=\"1.0\"?>" + body,
		"comment":       "<!-- draft -->" + body,
		"sibling":       "<page>" + body + "<revision>2</revision></page>",
		"empty sibling": "<page>" + body + "<revision/></page>",
		"whitespace":    "<article> " + xmlListReport + " </article>",
		"line endings":  "<article>\r\n" + xmlListReport + "\r\n</article>",
		"entity":        strings.Replace(body, " > ", " &gt; ", 1),
		"deep":          strings.Repeat("<item>", 6) + body + strings.Repeat("</item>", 6),
		"oversize":      body + strings.Repeat(" ", 8192),
		"extra rule":    "<article>SELECT season, CASE WHEN humidity > 30 THEN 'wet' ELSE 'dry' END AS state FROM climate WHERE pressure > 550 ORDER BY season LIMIT 60</article>",
		"changed view":  "<article>SELECT town, SUM(amount + surcharge) AS gross FROM parcels GROUP BY town</article>",
	} {
		t.Run(name, func(t *testing.T) {
			if v := a.Detect(target, documentRequest("application/xml", raw), client, nil); v.Action != "block" {
				t.Fatalf("unexpected XML decision %s", v.Action)
			}
		})
	}
	for _, media := range []string{"text/xml", "application/xml; charset=utf-8"} {
		if v := a.Detect(target, documentRequest(media, body), client, nil); v.Action != "block" {
			t.Fatalf("unexpected XML decision for %s", media)
		}
	}
}

func TestDocumentXMLTransactionEvidence(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	tx := a.current.Load().rules.waf.NewTransaction()
	defer tx.Close()
	const media, body = "application/xml", "<article>" + documentReport + "</article>"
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
		t.Fatal("incomplete XML body", err)
	}
	if in, err := tx.ProcessRequestBody(); err != nil || in == nil || in.RuleID != 949110 {
		t.Fatal("expected phase 2 score", err)
	}
	v := tx.(interface {
		Variables() plugintypes.TransactionVariables
	}).Variables()
	rules := tx.MatchedRules()
	source := func() *xmlDocumentNode { return documentXMLSource(media, []byte(body), v) }
	node := source()
	if node == nil || len(collectDocumentMatches(tx.ID(), rules, v, node)) != 1 ||
		documentMatches(tx.ID(), rules, v) != nil {
		t.Fatal("missing or incorrectly shared XML attribution")
	}
	for i, m := range rules {
		switch m.Rule().ID() {
		case 200000, 942100:
			missing := slices.Delete(slices.Clone(rules), i, i+1)
			duplicate := slices.Insert(slices.Clone(rules), i, m)
			if collectDocumentMatches(tx.ID(), missing, v, node) != nil ||
				collectDocumentMatches(tx.ID(), duplicate, v, node) != nil {
				t.Fatal("accepted missing or duplicate XML evidence")
			}
		}
	}
	v.TX().Set("sql_injection_score", []string{"10"})
	if collectDocumentMatches(tx.ID(), rules, v, node) != nil {
		t.Fatal("accepted different SQL score")
	}
	v.ArgsPost().Add("revision", "2")
	if source() != nil {
		t.Fatal("accepted mixed XML and ARGS sources")
	}
	v.ArgsPost().Remove("revision")
	v.RequestXML().Add("/*", documentReport)
	if source() != nil {
		t.Fatal("accepted repeated XML text")
	}
}
