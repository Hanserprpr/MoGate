package coraza

import (
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"

	"mogate/internal/engine/semantic"
	"mogate/internal/model"
)

const displayNotice = `Today's distance: {{ printf "%.2f" .route.length }} miles.`

func TestDocumentDisplayEvidenceAndReplay(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	target := site
	target.Engines.Semantic = true
	sem := semantic.New()
	const tabbed = "Daily total: {{\tprintf\t\"%d\" .count }}."
	media, form := simpleDocumentForm(t, displayNotice)
	var escaped strings.Builder
	if err := xml.EscapeText(&escaped, []byte(displayNotice)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ media, body, key, value string }{
		{"application/json", `{"page":{"notice":` + strconv.Quote(displayNotice) + "}}", "json.page.notice", displayNotice},
		{"application/x-www-form-urlencoded", "notice=" + url.QueryEscape(displayNotice), "notice", displayNotice},
		{media, form, "bodyText", displayNotice},
		{"application/xml", "<message>" + displayNotice + "</message>", "/message", displayNotice},
		{"application/xml", "<page><note>" + escaped.String() + "</note></page>", "/page/note", displayNotice},
		{"application/json", `{"item":` + strconv.Quote(tabbed) + "}", "json.item", tabbed},
	} {
		for _, accept := range []bool{false, true} {
			calls := 0
			a.SetDocumentChecks(DocumentChecks{
				CanonicalXML: true,
				Verify: func(model.Site, *http.Request, []DocumentMatch) bool {
					t.Fatal("display evidence passed to SELECT verifier")
					return false
				},
				Display: func(_ model.Site, view *http.Request, matches []DocumentMatch) bool {
					calls++
					want := []DocumentMatch{
						{ID: 932235, Key: tc.key, Value: tc.value, XML: tc.media == "application/xml"},
						{ID: 932260, Key: tc.key, Value: tc.value, XML: tc.media == "application/xml"},
					}
					if !slices.Equal(matches, want) {
						t.Fatal("missing or inconsistent display contributions")
					}
					m := matches[0]
					if !sem.VerifyCorazaDisplay(target, view, m.Key, m.Value, m.XML) {
						t.Errorf("semantic verifier failed to bind %s %s", tc.media, tc.key)
					}
					if b, err := io.ReadAll(view.Body); err != nil || string(b) != tc.body {
						t.Fatal("display verifier received a different body")
					}
					view.Header.Set("X-Review", "private")
					return accept
				},
			})
			r := documentRequest(tc.media, tc.body)
			got := a.Detect(target, r, client, nil)
			if calls != 1 || accept && got.Action != "" || !accept && (got.Action != "block" || got.RuleID != "932235") {
				t.Errorf("%s %s accept=%t calls=%d got %s %s", tc.media, tc.key, accept, calls, got.Action, got.RuleID)
			}
			if b, err := io.ReadAll(r.Body); err != nil || string(b) != tc.body || r.Header.Get("X-Review") != "" {
				t.Fatal("display review changed the request")
			}
			r.Body.Close()
		}
	}
}

func TestDocumentDisplayIsolation(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	target := site
	target.Engines.Semantic = true
	deny := func(model.Site, *http.Request, []DocumentMatch) bool {
		t.Error("unexpected document verification")
		return true
	}
	check := func(s model.Site, r *http.Request) {
		t.Helper()
		if v := a.Detect(s, r, client, nil); v.Action != "block" {
			t.Errorf("lost CRS decision for %s", r.Header.Get("Content-Type"))
		}
		r.Body.Close()
	}
	quoted := strconv.Quote(displayNotice)
	body := `{"section":` + quoted + "}"
	request := func() *http.Request { return documentRequest("application/json", body) }
	a.SetDocumentVerifier(deny)
	check(target, request())
	a.SetDocumentChecks(DocumentChecks{Display: deny})
	check(target, request())
	a.SetDocumentChecks(DocumentChecks{Verify: deny, Display: deny})
	xmlBody := "<message>" + strings.ReplaceAll(strings.ReplaceAll(displayNotice, "'", "&#39;"), "\"", "&#34;") + "</message>"
	if documentXMLPath([]byte(xmlBody), displayNotice, false) != "" {
		t.Fatal("quoted XML granted to the original SELECT proof")
	}
	check(target, documentRequest("application/xml", xmlBody))
	a.SetDocumentChecks(DocumentChecks{Verify: deny, Display: deny, CanonicalXML: true})
	for _, other := range []string{
		strings.ReplaceAll(xmlBody, "&#34;", "&quot;"),
		strings.Replace(xmlBody, "&#34;", "\"", 1),
		strings.ReplaceAll(xmlBody, "&#34;", "&#x22;"),
		"<notice>" + xmlBody + "<version>2</version></notice>",
	} {
		check(target, documentRequest("application/xml", other))
	}
	for _, other := range []string{
		`{"section":` + quoted + `,"other":` + quoted + "}",
		`{"section":` + quoted + `,"other":` + strconv.Quote(documentReport) + "}",
		`{"section":` + quoted + `,"SECTION":"draft"}`,
		`{"section":` + strconv.Quote(displayNotice+" "+displayNotice) + "}",
	} {
		check(target, documentRequest("application/json", other))
	}
	host := request()
	host.Host = "192.0.2.33"
	check(target, host)
	query := request()
	query.URL.RawQuery = "edition=3"
	query.RequestURI = query.URL.RequestURI()
	check(target, query)
	observe := target
	observe.Mode = "observe"
	check(observe, request())
	overridden := target
	overridden.CRSOverride.Enabled = true
	overridden.CRSOverride.ParanoiaLevel, overridden.CRSOverride.AnomalyThreshold = 1, 5
	check(overridden, request())
	editor := target
	editor.SemanticEditors = []model.SemanticEditor{{Language: "template", Method: "POST", Path: "/draft", Source: "json", Field: "/section"}}
	check(editor, request())
	if v := a.Detect(target, request(), client, func(string) bool { return false }); v.Action != "block" {
		t.Fatal("unexpected review with a rule exception")
	}
	for _, policy := range []model.Policy{
		{Coraza: model.CorazaConfig{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 7}},
		{Coraza: model.CorazaConfig{Enabled: true, ParanoiaLevel: 2, AnomalyThreshold: 5}},
		{Coraza: config, Groups: []model.CorazaGroup{{ID: "sqli", Enabled: false}}},
		{Coraza: config, Presets: []model.Preset{{Enabled: true, Paths: []string{"/draft"}, ExcludedRules: []string{"941320"}}}},
	} {
		if err := a.ReloadPolicy(policy); err != nil {
			t.Fatal(err)
		}
		check(target, request())
	}
	patch := model.VirtualPatch{Enabled: true, SecLang: `SecRule ARGS:json.section "@beginsWith Today" "id:710198,phase:2,t:none,deny,status:403,log,msg:'Hold notice'"`}
	if err := a.ReloadPolicy(model.Policy{Coraza: config, Patches: []model.VirtualPatch{patch}}); err != nil {
		t.Fatal(err)
	}
	if v := a.Detect(target, request(), client, nil); v.Action != "block" || v.RuleID != "710198" {
		t.Fatal("lost independent patch decision")
	}
}

func TestDocumentDisplayTransaction(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	tx := a.current.Load().rules.waf.NewTransaction()
	defer tx.Close()
	body := `{"note":` + strconv.Quote(displayNotice) + "}"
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
		t.Fatal("incomplete body", err)
	}
	if in, err := tx.ProcessRequestBody(); err != nil || in == nil || in.RuleID != 949110 {
		t.Fatal("expected score evaluator", err)
	}
	v := tx.(interface {
		Variables() plugintypes.TransactionVariables
	}).Variables()
	rules := tx.MatchedRules()
	valid := func(list []types.MatchedRule) bool {
		return len(documentContributions(tx.ID(), list, v, nil, true)) == 2
	}
	if !valid(rules) || documentMatches(tx.ID(), rules, v) != nil || documentContributions("other", rules, v, nil, true) != nil {
		t.Fatal("invalid evidence scope")
	}
	for i, m := range rules {
		if valid(slices.Delete(slices.Clone(rules), i, i+1)) || valid(slices.Insert(slices.Clone(rules), i, m)) {
			t.Fatalf("accepted missing or duplicate record %d", m.Rule().ID())
		}
		if m.Rule().ID() != 932235 && m.Rule().ID() != 932260 {
			continue
		}
		data := m.MatchedDatas()[0]
		for _, mutate := range []func(*payloadData){
			func(d *payloadData) { d.capture = "" },
			func(d *payloadData) { d.capture = strings.Replace(d.capture, "{{ printf ", "{{printf ", 1) },
			func(d *payloadData) { d.source = variables.ArgsGet },
			func(d *payloadData) { d.value += " " },
			func(d *payloadData) { d.key = "json.other" },
		} {
			d := payloadData{MatchData: data, key: data.Key(), value: data.Value(), source: data.Variable(), capture: data.Data()}
			mutate(&d)
			changed := slices.Clone(rules)
			changed[i] = payloadRule{MatchedRule: m, matches: []types.MatchData{d}}
			if valid(changed) {
				t.Fatal("accepted changed original match")
			}
		}
	}
	for _, key := range []string{
		"rce_score", "sql_injection_score", "xss_score", "php_injection_score", "session_fixation_score",
		"rfi_score", "lfi_score", "http_violation_score", "blocking_inbound_anomaly_score", "detection_inbound_anomaly_score",
		"inbound_anomaly_score_pl1", "inbound_anomaly_score_pl2", "inbound_anomaly_score_pl3", "inbound_anomaly_score_pl4",
		"blocking_paranoia_level", "detection_paranoia_level", "critical_anomaly_score", "inbound_anomaly_score_threshold",
	} {
		original := slices.Clone(v.TX().Get(key))
		v.TX().Set(key, []string{"7"})
		if valid(rules) {
			t.Fatalf("accepted inconsistent %s", key)
		}
		v.TX().Set(key, original)
	}
}
