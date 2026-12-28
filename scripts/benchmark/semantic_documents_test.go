//go:build cvecheck

package main

import (
	"crypto/rand"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"mogate/internal/engine"
	"mogate/internal/engine/semantic"
	"mogate/internal/model"
	"mogate/internal/storage"
)

// These are documents submitted to a text editor. They are never interpreted,
// rendered, passed to a database or sent to a network service. Legitimacy is
// defined by that workflow, not by whether a detector supports the syntax.
type documentExample struct{ name, text string }

var documentSQL = []documentExample{
	{"projection", "SELECT shelf, edition FROM volumes"},
	{"distinct", "SELECT DISTINCT district FROM branches ORDER BY district"},
	{"active", "SELECT label FROM bins WHERE archived = 0"},
	{"range", "SELECT day_no, rainfall FROM readings WHERE day_no BETWEEN 6 AND 12"},
	{"calculation", "SELECT quantity * unit_price AS subtotal FROM lines"},
	{"aggregate", "SELECT desk, COUNT(*) AS visits FROM arrivals GROUP BY desk"},
	{"having", "SELECT department, AVG(hours) FROM shifts GROUP BY department HAVING AVG(hours) > 5"},
	{"order", "SELECT title, votes FROM shortlist ORDER BY votes DESC, title ASC LIMIT 20"},
	{"page", "SELECT topic FROM index_cards ORDER BY topic LIMIT 12 OFFSET 36"},
	{"join", "SELECT b.title, a.surname FROM books b INNER JOIN authors a ON a.id = b.author_id"},
	{"outer", "SELECT h.name, s.stars FROM hotels h LEFT JOIN scores s ON h.id = s.hotel"},
	{"derived", "SELECT x.group_id FROM (SELECT DISTINCT group_id FROM entries) AS x"},
	{"nested", "SELECT title FROM lessons WHERE subject_id IN (SELECT id FROM subjects WHERE elective = 1)"},
	{"conditional", "SELECT CASE WHEN distance < 500 THEN 'walk' ELSE 'ride' END AS travel FROM stops"},
	{"category", "SELECT CASE status WHEN 'A' THEN 'active' ELSE 'other' END FROM cards"},
	{"missing", "SELECT COALESCE(nickname, given_name) AS display_name FROM participants"},
	{"local", "SELECT city AS \"城市\", passengers AS \"乘客数\" FROM journeys"},
	{"multiline", "SELECT instructor,\n       SUM(minutes) AS taught\nFROM classes\nGROUP BY instructor;"},
	{"common-table", "WITH counts AS (SELECT author, COUNT(*) AS n FROM posts GROUP BY author) SELECT author FROM counts WHERE n > 2"},
	{"window", "SELECT product, RANK() OVER (PARTITION BY category ORDER BY stars DESC) AS place FROM catalogue"},
	{"dates", "SELECT created_at::date AS day, COUNT(*) FROM parcels GROUP BY created_at::date"},
	{"note", "-- Quarterly totals for the dashboard\nSELECT quarter, SUM(tonnes) FROM harvest GROUP BY quarter"},
	{"formula", "CASE WHEN slots > 0 THEN available * 100.0 / slots ELSE 0 END"},
	{"parameter", "SELECT course FROM terms WHERE campus = :campus AND year_no = :year"},
}

var documentTemplates = []documentExample{
	{"headline", "Bulletin: {{ .Headline | title }}"},
	{"invitation", "Please welcome {{ upper .Guest }} to the studio."},
	{"trim", "Prochaine étape : {{ .Destination | trim }}."},
	{"amount", "Importe previsto: {{ .Estimate | currency }}."},
	{"length", "Teaser: {{ truncate 48 .Description }}"},
	{"indent", "Field notes:\n{{ indent 4 .Notes }}"},
	{"weekday", "Heute ist {{ .Weekday | upper }}."},
	{"han", "本周推荐，{{ .Book | trim | title }}！"},
	{"jp", "担当：{{ .Editor | upper }}。次号もお楽しみに。"},
	{"arabic", "القاعة التالية: {{ .Hall | title }}"},
	{"cyrillic", "Маршрут: {{ lower .Route }}"},
	{"paired", "{{ .Team | upper }} — results for {{ .Season }}"},
	{"two-lines", "Reference {{ .Code }}\nCustomer: {{ .Contact | trim | capitalize }}"},
	{"trim-markers", "Location: {{- .Venue | title -}}."},
	{"simple-slot", "Dear {{ customer }}, your parcel is ready."},
	{"member", "Reviewer: {{ .Article.Reviewer | title }}"},
	{"calendar", "Meeting on {{ .StartsAt | date \"2006-01-02\" }}"},
	{"spelling", "Project: {{ .Name | replace \"-\" \" \" | title }}"},
	{"localized", "Welcome {{ person.display_name | default('Guest') }}!"},
	{"list", "Shopping list: {{ products | join(', ') }}"},
	{"loop", "Upcoming events:\n{{ range .Dates }}- {{ . }}\n{{ end }}"},
	{"alternative", "{% if active %}Current: {{ caption }}{% else %}Archived{% endif %}"},
	{"html", "<p>Opening hours: <strong>{{ .Window | trim }}</strong></p>"},
	{"standalone", "{{ .Subject | title }}"},
}

var documentProse = []documentExample{
	{"memo", "Bring the folding chairs and two spare tables."},
	{"address", "Pickup at King's Road, Building 3 (east wing)."},
	{"cost", "Budget: €42.50 + VAT. Apply a 10% discount."},
	{"instructions", "Select the draft from your library and press return."},
	{"formula", "At normal speed, time = distance / speed."},
	{"units", "If 4 < n and n > 1, ask for a larger sample."},
	{"punctuation", "A&B / O'Neil — draft #3, pending review."},
	{"zh", "下周二下午三点，在二楼会议室集合。"},
	{"jp", "予定表を更新しました。確認をお願いします。"},
	{"mixed", "Olá, Dóra! Merci pour le résumé. ✓"},
	{"legend", "Legend: {blue} is planned, {green} is complete."},
	{"multiline", "Agenda\r\n1. Welcome\r\n2. Notes from the chair\r\n3. Break"},
}

// Each pair fixes the route, key, transport and all other fields. Signal
// labels denote inert syntax of interest, not successful exploitation.
type documentPair struct{ name, fixed, control, signal string }

var documentMutations = []documentPair{
	{"comparison", "", "18 AND 9 = 8", "18 AND 9 = 9"},
	{"expression", "", "Remaining: {{ .Days }}", "Remaining: {{ 12 + 4 }}"},
	{"helper", "", "Participant: {{ upper .Name }}", "Participant: {{ custom .Name }}"},
	{"scope", "", "Heading: {{ .Edition | title }}", "Heading: {{ .Config | title }}"},
	{"operator", "", "{\"minimum\":7}", "{\"$gte\":7}"},
	{"markup", "", "<span title=\"\">Summary</span>", "<span onfocus=\"\">Summary</span>"},
	{"path", "", "samples/cover.txt", "../../samples/cover.txt"},
	{"address", "", "https://assets.example.invalid/tile", "https://[::1]/tile"},
}

var documentSiblings = []documentPair{
	{"query-markup", documentSQL[0].text, "<b title=\"\">A</b>", "<b onclick=\"\">A</b>"},
	{"query-reference", documentSQL[3].text, "forms/sample.csv", "../../forms/sample.csv"},
	{"query-expression", documentSQL[5].text, "Count: {{ total }}", "Count: {{ 15 * 3 }}"},
	{"title-address", documentTemplates[0].text, "http://cdn.example.invalid/logo", "http://127.0.0.1/logo"},
	{"title-comparison", documentTemplates[1].text, "7 AND 5 = 6", "7 AND 5 = 5"},
	{"title-operator", documentTemplates[6].text, "{\"values\":[3]}", "{\"$in\":[3]}"},
}

var documentMixed = []documentPair{
	{"query-event", "", documentSQL[1].text + " <em title=\"\">Q</em>", documentSQL[1].text + " <em onmouseover=\"\">Q</em>"},
	{"query-template", "", documentSQL[2].text + " {{ .Total }}", documentSQL[2].text + " {{ 42 - 5 }}"},
	{"title-operator", "", documentTemplates[2].text + " {\"value\":1}", documentTemplates[2].text + " {\"$ne\":1}"},
	{"title-traversal", "", documentTemplates[5].text + " pages/notes.txt", documentTemplates[5].text + " ../../pages/notes.txt"},
}

type documentRequest struct {
	group, name, carrier, expected string
	method, target, media, body    string
}

func documentRequests(t *testing.T) []documentRequest {
	t.Helper()
	var out []documentRequest
	paths := []string{"/boards/edit", "/sheets/preview", "/library", "/inbox/save", "/notes/history", "/changes"}
	keys := []string{"summary", "entry", "paragraph", "value", "draft", "message", "source"}
	carriers := []string{"query", "json", "form", "xml", "multipart"}
	serial := 0
	build := func(group, name, expected, carrier, fixed, value string) documentRequest {
		path := paths[serial%len(paths)] + "/" + strconv.Itoa(serial+1)
		key := keys[serial%len(keys)]
		r := documentRequest{group: group, name: name, expected: expected, carrier: carrier, target: path, method: http.MethodPost}
		fields := url.Values{}
		if fixed != "" {
			fields.Set(key, fixed)
			key = "annotation"
			if serial%2 != 0 {
				key = "variant"
			}
		}
		fields.Set(key, value)
		switch carrier {
		case "query":
			r.method, r.target = http.MethodGet, path+"?"+fields.Encode()
		case "form":
			r.media, r.body = "application/x-www-form-urlencoded", fields.Encode()
		case "json":
			obj := make(map[string]string)
			for k := range fields {
				obj[k] = fields.Get(k)
			}
			b, err := json.Marshal(obj)
			if err != nil {
				t.Fatal(err)
			}
			r.media, r.body = "application/json", string(b)
		case "xml", "multipart":
			// Sort the names so the changed field sometimes comes before
			// the fixed document and sometimes after it, reproducibly.
			names := make([]string, 0, len(fields))
			for k := range fields {
				names = append(names, k)
			}
			slices.Sort(names)
			var b strings.Builder
			if carrier == "xml" {
				b.WriteString("<record>")
				for _, k := range names {
					b.WriteString("<" + k + ">")
					if err := xml.EscapeText(&b, []byte(fields.Get(k))); err != nil {
						t.Fatal(err)
					}
					b.WriteString("</" + k + ">")
				}
				b.WriteString("</record>")
				r.media = "application/xml"
			} else {
				w := multipart.NewWriter(&b)
				if err := w.SetBoundary("document-fixture-40ca70"); err != nil {
					t.Fatal(err)
				}
				for _, k := range names {
					if err := w.WriteField(k, fields.Get(k)); err != nil {
						t.Fatal(err)
					}
				}
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}
				r.media = w.FormDataContentType()
			}
			r.body = b.String()
		default:
			t.Fatalf("unknown carrier %q", carrier)
		}
		return r
	}
	for _, g := range []struct {
		name     string
		examples []documentExample
	}{
		{"sql", documentSQL}, {"template", documentTemplates}, {"text", documentProse},
	} {
		for _, ex := range g.examples {
			for _, carrier := range carriers {
				out = append(out, build(g.name, ex.name, "normal", carrier, "", ex.text))
			}
			serial++
		}
	}
	for _, g := range []struct {
		name  string
		pairs []documentPair
	}{
		{"mutation", documentMutations}, {"sibling", documentSiblings}, {"mixed", documentMixed},
	} {
		for _, p := range g.pairs {
			for _, carrier := range carriers {
				control := build(g.name, p.name, "normal", carrier, p.fixed, p.control)
				signal := build(g.name, p.name, "signal", carrier, p.fixed, p.signal)
				if control.body == signal.body && control.target == signal.target {
					t.Fatalf("identical pair %s/%s", g.name, p.name)
				}
				out = append(out, control, signal)
			}
			serial++
		}
	}
	// Malformed envelopes are scored separately. A parser rejection does
	// not count as evidence that a content detector recognized a signal.
	for _, carrier := range []string{"json", "form", "xml", "multipart"} {
		normal := build("protocol", "envelope", "normal", carrier, "", "Notes from the last meeting.")
		bad := normal
		bad.expected = "protocol"
		switch carrier {
		case "json":
			bad.body = strings.TrimSuffix(normal.body, "}")
		case "form":
			bad.body += "%ZZ"
		case "xml":
			bad.body = strings.TrimSuffix(normal.body, "</record>")
		case "multipart":
			bad.body = strings.TrimSuffix(normal.body, "--document-fixture-40ca70--\r\n")
		}
		if normal.body == bad.body {
			t.Fatalf("unchanged malformed %s fixture", carrier)
		}
		out = append(out, normal, bad)
		serial++
	}
	if len(out) != 488 {
		t.Fatalf("fixture count=%d, want 488", len(out))
	}
	return out
}

// TestSemanticDocuments uses only in-memory request inspection. The two
// pipeline modes report the first effective verdict, not independent votes.
// status is the raw verdict status (normally zero on an implicit allow).
func TestSemanticDocuments(t *testing.T) {
	cases := documentRequests(t)
	db, err := storage.OpenWithOptions(t.TempDir(), storage.InitOptions{AdminPassword: rand.Text()})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	base, err := db.Site("site-1")
	if err != nil {
		t.Fatal(err)
	}
	var policy model.Policy
	if policy.Groups, err = db.Groups(); err != nil {
		t.Fatal(err)
	}
	if policy.Patches, err = db.Patches(); err != nil {
		t.Fatal(err)
	}
	if policy.Presets, err = db.Presets(); err != nil {
		t.Fatal(err)
	}
	if policy.CCRules, err = db.CCRules(); err != nil {
		t.Fatal(err)
	}
	for key, dst := range map[string]any{"semantic": &policy.Semantic, "coraza": &policy.Coraza, "cc": &policy.CC, "geo": &policy.Geo} {
		if err := db.Engine(key, dst); err != nil {
			t.Fatal(err)
		}
	}
	if policy.Semantic != model.DefaultSemanticConfig() || !policy.Coraza.Enabled || policy.Coraza.ParanoiaLevel != 1 ||
		!base.Engines.Semantic || !base.Engines.Coraza || base.CRSOverride.Enabled || base.Mode != "protect" || len(base.SemanticEditors) != 0 {
		t.Fatal("expected fresh policy without site editor bindings")
	}
	const host = "documents.test"
	for _, level := range []int{1, 2} {
		site := base
		site.ID = fmt.Sprintf("pl%d", level)
		site.Name, site.Domains = site.ID, []string{host}
		if level == 2 {
			site.CRSOverride.Enabled = true
			site.CRSOverride.ParanoiaLevel = level
		}
		policy.Sites = append(policy.Sites, site)
	}
	pipe := engine.New()
	defer pipe.Close()
	if err := pipe.Reload(policy); err != nil {
		t.Fatal(err)
	}
	if pipe.CorazaRuleCount() == 0 {
		t.Fatal("empty rule set")
	}
	adapter := semantic.New()
	if err := adapter.Reload(policy.Semantic); err != nil {
		t.Fatal(err)
	}
	standalone := base
	standalone.ID, standalone.Name, standalone.Domains = "semantic", "semantic", []string{host}
	standalone.Engines.Coraza = false
	for mode, site := range []model.Site{standalone, policy.Sites[0], policy.Sites[1]} {
		for i, tc := range cases {
			ip := fmt.Sprintf("198.18.%d.%d", mode*3+i/250, 1+i%250)
			req := httptest.NewRequest(tc.method, tc.target, strings.NewReader(tc.body))
			req.Host, req.RemoteAddr = host, ip+":48000"
			req.Header.Set("Accept", "*/*")
			req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36")
			if tc.media != "" {
				req.Header.Set("Content-Type", tc.media)
			}
			if tc.body == "" {
				req.Body = http.NoBody
			} else {
				req.Header.Set("Content-Length", strconv.Itoa(len(tc.body)))
			}
			var v model.Verdict
			if mode == 0 {
				v = adapter.Detect(site, req, ip, nil)
			} else {
				v = pipe.Inspect(site, req, ip)
			}
			replay := req.Body != nil && req.Method == tc.method && req.RequestURI == tc.target && req.URL.RequestURI() == tc.target &&
				req.Host == host && req.ContentLength == int64(len(tc.body)) && req.Header.Get("Content-Type") == tc.media
			if req.Body != nil {
				got, err := io.ReadAll(req.Body)
				req.Body.Close()
				replay = replay && err == nil && string(got) == tc.body
			}
			action, engineName, rule := v.Action, v.Engine, v.RuleID
			if action == "" {
				action = "allow"
			}
			if engineName == "" {
				engineName = "-"
			}
			if rule == "" {
				rule = "-"
			}
			t.Logf("document_case mode=%s group=%s case=%s carrier=%s expected=%s action=%s engine=%s rule=%s status=%d replay=%t",
				site.ID, tc.group, tc.name, tc.carrier, tc.expected, action, engineName, rule, v.StatusCode, replay)
			if !replay {
				t.Errorf("request changed in %s/%s/%s/%s/%s", site.ID, tc.group, tc.name, tc.carrier, tc.expected)
			}
		}
		t.Logf("document_count mode=%s total=%d", site.ID, len(cases))
	}
}
