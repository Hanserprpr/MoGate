package coraza

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"

	"mogate/internal/model"
)

const documentReport = "SELECT region, COUNT(*) AS total FROM orders GROUP BY region"

func documentRequest(media, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/draft", strings.NewReader(body))
	r.Header.Set("Content-Type", media)
	r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	r.Header.Set("User-Agent", "Mozilla/5.0")
	r.Header.Set("Accept", "application/json")
	return r
}

func TestDocumentEvidenceAndReplay(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	target := site
	target.Engines.Semantic = true
	const product = "SELECT sku, price * quantity AS total FROM items ORDER BY sku"
	const both = "SELECT item, price, quantity, price * quantity AS revenue FROM sales ORDER BY item"
	for _, tc := range []struct {
		value string
		ids   []int
	}{
		{documentReport, []int{942100}},
		{product, []int{942360}},
		{both, []int{942100, 942360}},
	} {
		for _, media := range []string{"application/json", "application/x-www-form-urlencoded"} {
			key, body := "note", "note="+url.QueryEscape(tc.value)+"&version=2"
			if media == "application/json" {
				key, body = "json.report.note", `{"report":{"note":"`+tc.value+`"},"version":2}`
			}
			for _, accept := range []bool{false, true} {
				r := documentRequest(media, body)
				calls := 0
				a.SetDocumentVerifier(func(_ model.Site, view *http.Request, matches []DocumentMatch) bool {
					calls++
					var ids []int
					for _, m := range matches {
						ids = append(ids, m.ID)
						if m.Key != key || m.Value != tc.value {
							t.Fatal("match did not identify the original body value")
						}
					}
					if !slices.Equal(ids, tc.ids) {
						t.Fatalf("missing contributions: %v", ids)
					}
					data, err := io.ReadAll(view.Body)
					if err != nil || string(data) != body {
						t.Fatal("verifier did not receive intact body", err)
					}
					view.Body.Close()
					view.Header.Set("X-Review", "private")
					return accept
				})
				got := a.Detect(target, r, client, nil)
				if calls != 1 || accept && got.Action != "" || !accept && got.Action != "block" {
					t.Fatalf("%s ids=%v accept=%t calls=%d action=%s id=%s", media, tc.ids, accept, calls, got.Action, got.RuleID)
				}
				if data, err := io.ReadAll(r.Body); err != nil || string(data) != body || r.Header.Get("X-Review") != "" {
					t.Fatal("verifier changed the original request", err)
				}
			}
		}
	}
	a.SetDocumentVerifier(nil)
	r := documentRequest("application/json", `{"note":"`+documentReport+`"}`)
	if got := a.Detect(target, r, client, nil); got.RuleID != "942100" || got.Action != "block" {
		t.Fatalf("default decision changed: %s %s", got.RuleID, got.Action)
	}
}

func TestDocumentRequiresIsolatedEvidence(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	target := site
	target.Engines.Semantic = true
	const body = `{"note":"` + documentReport + `"}`
	a.SetDocumentVerifier(func(model.Site, *http.Request, []DocumentMatch) bool {
		t.Error("unexpected document review")
		return true
	})
	for name, data := range map[string]string{
		"two fields":         `{"note":"` + documentReport + `","other":"` + documentReport + `"}`,
		"different evidence": `{"note":"` + documentReport + `","other":"SELECT sku, price * quantity AS total FROM items ORDER BY sku"}`,
		"case alias":         `{"note":"` + documentReport + `","Note":"day"}`,
		"duplicate":          `{"note":"` + documentReport + `","note":"day"}`,
		"flattened alias":    `{"outer":{"note":"` + documentReport + `"},"outer.note":"day"}`,
		"other detection":    `{"note":"SELECT CASE WHEN total > 0 THEN total ELSE 0 END AS value FROM items"}`,
		"alternate view":     `{"note":"SELECT price AS amount, (quantity + 1) AS n FROM list"}`,
		"malformed":          strings.TrimSuffix(body, "}"),
	} {
		t.Run(name, func(t *testing.T) {
			r := documentRequest("application/json", data)
			if got := a.Detect(target, r, client, nil); got.Action != "block" {
				t.Fatalf("unexpected decision %s", got.Action)
			}
		})
	}
	for name, mutate := range map[string]func(*http.Request){
		"query":             func(r *http.Request) { r.URL.RawQuery = "lang=en"; r.RequestURI = r.URL.RequestURI() },
		"nested URI":        func(r *http.Request) { r.RequestURI = "/draft%2541" },
		"length absent":     func(r *http.Request) { r.Header.Del("Content-Length") },
		"wrong length":      func(r *http.Request) { r.ContentLength++ },
		"encoding":          func(r *http.Request) { r.Header.Set("Content-Encoding", "identity") },
		"host warning":      func(r *http.Request) { r.Host = "192.0.2.3" },
		"additional header": func(r *http.Request) { r.Header.Set("User-Agent", documentReport) },
		"unknown size":      func(r *http.Request) { r.ContentLength = -1 },
		"query method":      func(r *http.Request) { r.Method = http.MethodGet },
	} {
		t.Run(name, func(t *testing.T) {
			r := documentRequest("application/json", body)
			mutate(r)
			if got := a.Detect(target, r, client, nil); got.Action != "block" {
				t.Fatalf("unexpected decision %s", got.Action)
			}
		})
	}
	r := documentRequest("application/json", body)
	if got := a.Detect(site, r, client, nil); got.Action != "block" {
		t.Fatal("semantic stage disabled")
	}
	if got := a.Detect(target, documentRequest("application/json", body), client, func(string) bool { return false }); got.Action != "block" {
		t.Fatal("unexpected review with exception predicate")
	}
}

func TestDocumentKeepsDirectDenialsAndHigherParanoia(t *testing.T) {
	var a Adapter
	target := site
	target.Engines.Semantic = true
	const body = `{"note":"` + documentReport + `","state":"pending"}`
	a.SetDocumentVerifier(func(model.Site, *http.Request, []DocumentMatch) bool {
		t.Fatal("direct denial or additional CRS evidence reached document verifier")
		return true
	})
	high := config
	high.ParanoiaLevel = 2
	load(t, &a, high)
	if got := a.Detect(target, documentRequest("application/json", body), client, nil); got.Action != "block" {
		t.Fatal("higher paranoia rules were not retained")
	}
	patch := model.VirtualPatch{Enabled: true, SecLang: `SecRule ARGS:json.state "@streq pending" "id:710199,phase:2,t:none,deny,status:403,log,msg:'Hold draft'"`}
	if err := a.ReloadPolicy(model.Policy{Coraza: config, Patches: []model.VirtualPatch{patch}}); err != nil {
		t.Fatal(err)
	}
	if got := a.Detect(target, documentRequest("application/json", body), client, nil); got.Action != "block" || got.RuleID != "710199" {
		t.Fatalf("independent patch decision changed: %s %s", got.Action, got.RuleID)
	}
}

func TestDocumentChecksTransactionAndScore(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	tx := a.current.Load().rules.waf.NewTransaction()
	defer tx.Close()
	const body = `{"note":"` + documentReport + `"}`
	r := documentRequest("application/json", body)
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
	vars := tx.(interface {
		Variables() plugintypes.TransactionVariables
	}).Variables()
	matches := tx.MatchedRules()
	if len(documentMatches(tx.ID(), matches, vars)) != 1 {
		t.Fatal("missing document evidence")
	}
	if documentMatches("other", matches, vars) != nil || documentMatches(tx.ID(), matches[:len(matches)-1], vars) != nil {
		t.Fatal("accepted cross-transaction evidence or missing evaluator")
	}
	// Inject a duplicate rule record into a copy, never the live transaction.
	dup := slices.Clone(matches)
	for _, m := range matches {
		if m.Rule().ID() == 942100 {
			dup = slices.Insert(dup, len(dup)-1, m)
			break
		}
	}
	if documentMatches(tx.ID(), dup, vars) != nil {
		t.Fatal("accepted a duplicate contribution")
	}
	for _, name := range []string{"sql_injection_score", "inbound_anomaly_score_pl1", "blocking_inbound_anomaly_score", "detection_inbound_anomaly_score", "inbound_anomaly_score_pl2", "inbound_anomaly_score_threshold"} {
		previous := slices.Clone(vars.TX().Get(name))
		vars.TX().Set(name, []string{"7"})
		if documentMatches(tx.ID(), matches, vars) != nil {
			t.Fatalf("ignored inconsistent score %s", name)
		}
		vars.TX().Set(name, previous)
	}
}
