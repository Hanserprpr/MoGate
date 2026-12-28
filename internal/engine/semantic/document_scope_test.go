package semantic

import (
	"encoding/json"
	"io"
	"net/url"
	"strings"
	"testing"

	"mogate/internal/model"
)

func TestReportLabelScope(t *testing.T) {
	const label = "CASE state WHEN 1 THEN 'Enabled' ELSE 'Paused' END"
	const report = "SELECT rack, " + label + " AS badge FROM inventory WHERE venue=2 ORDER BY rack LIMIT 12"
	if reportDocument.explains("sem-sqli-case") || !labelReport.explains("sem-sqli-case") ||
		!labelReport.explains("sem-sqli-select") || labelReport.explains("sem-sqli-subquery") ||
		labelReport.explains("sem-sqli-relation") || labelReport.explains("sem-sqli-tautology") {
		t.Fatal("structural evidence exceeded the label column")
	}
	a := New()
	dual := model.Site{Engines: model.Engines{Semantic: true, Coraza: true}}
	encode := func(v, companion string) sample {
		t.Helper()
		raw, err := json.Marshal(map[string]string{"plan": v, "more": companion})
		if err != nil {
			t.Fatal(err)
		}
		return jsonPost("/journals", string(raw))
	}
	for _, target := range []model.Site{site, dual} {
		for _, v := range []sample{encode(report, "2"), form("/articles", report)} {
			req := v.request()
			for range 2 {
				if got := a.Detect(target, req, "", nil); got.Action != "" {
					t.Fatalf("label: %+v", got)
				}
			}
			raw, err := io.ReadAll(req.Body)
			req.Body.Close()
			if err != nil || string(raw) != v.body {
				t.Fatal("body not restored")
			}
		}
		for _, tc := range []sample{search(report), encode(label, "draft"), encode(report, label),
			encode(report, "SELECT rack FROM inventory"), encode(report, "{{ 1 + 6 }}"),
			encode(strings.Replace(report, "'Paused'", "'Enabled'", 1), "draft"),
			encode(strings.Replace(report, "CASE state WHEN 1", "CASE WHEN state=1", 1), "draft")} {
			r := tc.request()
			if got := a.Detect(target, r, "", nil); got.Action != "block" {
				t.Errorf("unexplained input %s %q: %+v", tc.path, tc.body, got)
			}
			if r.Body != nil {
				r.Body.Close()
			}
		}
	}
	if reviewDocument(encode(docReport, "draft").request(), "sem-sqli-case", docReport, documentTarget{}, nil, nil) {
		t.Fatal("an ordinary report explained a CASE finding")
	}
	if !a.VerifyCorazaDocument(dual, encode(report, "draft").request(), "json.plan", report) ||
		a.VerifyCorazaDocument(dual, encode(report, "draft").request(), "json.more", report) ||
		a.VerifyCorazaDocument(dual, encode(report, label).request(), "json.plan", report) {
		t.Fatal("argument attribution failed")
	}
}

func TestDistinctMeasures(t *testing.T) {
	for _, agg := range []string{"COUNT", "SUM", "AVG"} {
		const format = "SELECT venue, MEASURE FROM admissions GROUP BY venue"
		report := func(arg string) string {
			return strings.Replace(format, "MEASURE", agg+"(DISTINCT "+arg+") AS measure", 1)
		}
		for _, col := range []string{"visitor", "admissions.seat"} {
			q := report(col)
			if !safeSQLDocument(q) || !safeSQLEditorValue(q) {
				t.Errorf("valid distinct measure %q", q)
			}
			s := scan{cfg: model.DefaultSemanticConfig()}
			s.sql(q)
			if s.best.RuleID != "sem-sqli-select" {
				t.Errorf("lost ordinary evidence: %+v", s.best)
			}
			r := form("/totals", q).request()
			got := New().Detect(site, r, "", nil)
			r.Body.Close()
			if got.Action != "" {
				t.Errorf("distinct measure %q: %+v", q, got)
			}
		}
		for _, bad := range []string{"*", "1", "unknown.col", "", "DISTINCT visitor", "visitor,other", "visitor+1", "LOWER(place)"} {
			if safeSQLDocument(report(bad)) {
				t.Errorf("unexpected measure %q", report(bad))
			}
		}
	}
}

func TestCombinedMeasures(t *testing.T) {
	for _, q := range []string{
		"SELECT team, SUM(hours * rate) AS total FROM shifts GROUP BY team ORDER BY total DESC",
		"SELECT district, AVG(end_count - start_count) AS change FROM stores GROUP BY district",
		"SELECT b.label, SUM(a.base + a.tax) AS gross FROM orders a JOIN zones b ON a.zone=b.id GROUP BY b.label",
	} {
		if !safeSQLDocument(q) || !safeSQLEditorValue(q) {
			t.Fatalf("unrecognized measure: %s", q)
		}
		a := New()
		if v := a.Detect(site, search(q).request(), "", nil); v.Action != "block" {
			t.Errorf("lost ordinary signal: %s", q)
		}
		r := jsonPost("/details", `{"plan":"`+q+`"}`).request()
		if v := a.Detect(site, r, "", nil); v.Action != "" {
			t.Errorf("grouped measure: %+v", v)
		}
		r.Body.Close()
	}
	for _, bad := range []string{
		"SUM(quantity * 0) AS zero", "SUM(quantity * quantity) AS square", "AVG(x.cost - cost) AS amount",
		"SUM(total * ?) AS amount", "SUM(units * rate)", "AVG(LOWER(name)) AS label",
		"SUM(cost - base + tax) AS amount", "COUNT(cost * units) AS amount", "AVG(DISTINCT a * b) AS mean",
	} {
		if safeSQLDocument("SELECT district, " + bad + " FROM stock GROUP BY district") {
			t.Errorf("unexpected measure: %s", bad)
		}
	}
}

func TestReportNamespaces(t *testing.T) {
	for _, q := range []string{
		"SELECT district, LOWER(place) AS label FROM venue WHERE label = ? ORDER BY label LIMIT 10",
		"SELECT dept, CASE level WHEN 1 THEN 'Open' ELSE 'Closed' END AS state, COUNT(*) FROM ticket GROUP BY dept, level, state",
		"SELECT aisle, SUM(qty) AS amount FROM movement GROUP BY aisle, amount",
		"SELECT dept, LOWER(place) AS label, ABS(price) AS price FROM sale ORDER BY label, price LIMIT 30",
		"SELECT DISTINCT day, team FROM games WHERE rank > 4 ORDER BY score LIMIT 4",
		"SELECT DISTINCT a.id, b.title FROM halls a JOIN shows b ON a.id=b.room ORDER BY b.id",
		"SELECT DISTINCT team, AVG(score) AS avg_points FROM games GROUP BY team, day ORDER BY day",
	} {
		if safeSQLDocument(q) {
			t.Errorf("unresolved or hidden sort column: %s", q)
		}
	}
	for _, q := range []string{
		"SELECT DISTINCT a.id, b.title FROM halls a JOIN shows b ON a.id=b.room ORDER BY a.id",
		"SELECT DISTINCT day AS date_text, team FROM games WHERE rank > 4 ORDER BY date_text LIMIT 4",
		"SELECT dept, SUM(qty) AS items FROM movement m WHERE m.items > 4 GROUP BY dept",
		"SELECT aisle, SUM(qty) AS amount FROM movement WHERE amount > 4 GROUP BY aisle",
		"SELECT district, COUNT(*) AS visits FROM venue WHERE visits > 2 GROUP BY district ORDER BY district",
	} {
		if !safeSQLDocument(q) {
			t.Errorf("lost scoped report: %s", q)
		}
	}
}

func TestFormTemplateReassembly(t *testing.T) {
	const text = "通知，{{ .Name | trim }}！"
	pair := "piece=" + url.QueryEscape(text)
	a := New()
	for _, other := range []string{"caption=Ann%C3%A9e+2025", "page=note", "index=15", "caption=100.12"} {
		for _, body := range []string{pair + "&" + other, other + "&" + pair, other + "&" + pair + "&last=1"} {
			if got := a.Detect(site, post("/notes", "application/x-www-form-urlencoded", body).request(), "", nil); got.Action != "" {
				t.Errorf("expected folded document %q: %+v", body, got)
			}
		}
	}
	for _, other := range []string{"piece=1", "PIECE=2", "%70iece=0", "t=%7B%7B+1+%2B+2+%7D%7D", "x=%7B", "x=%257D", "x=token", "p=SELECT+room+FROM+items"} {
		for _, body := range []string{pair + "&" + other, other + "&" + pair} {
			if got := a.Detect(site, post("/notes", "application/x-www-form-urlencoded", body).request(), "", nil); got.Action != "block" {
				t.Errorf("bad sibling %q: %+v", body, got)
			}
		}
	}
	proof := documentProof{value: text, path: "piece", kind: displayDocument}
	target := "piece=" + foldWide(text)
	for _, other := range []string{"a=1" + target, "a=1&" + target + "z", target + "&other=%7B%7B", "x={$}&" + target, target + "&" + target, "x=％&" + target} {
		if proof.repeatedDisplay(other) {
			t.Errorf("unattributed action %q", other)
		}
	}
}

func TestDocumentJSONScalarBudget(t *testing.T) {
	a := New()
	for _, report := range []string{docReport, strings.Replace(docReport, "FROM", "\\nFROM", 1)} {
		for _, tc := range []struct {
			v     string
			allow bool
		}{
			{"null", true}, {"false", true}, {strings.Repeat("9", metadataBytes) + strings.Repeat(" ", 140), true},
			{strings.Repeat("8", metadataBytes+1), false}, {"[]", false}, {"[1]", false},
			{`{"group":[]}`, false}, {`"token"`, false},
		} {
			raw := `{"plan":"` + report + `","meta":` + tc.v + `}`
			req := jsonPost("/reports", raw).request()
			got := a.Detect(site, req, "", nil)
			if (got.Action == "") != tc.allow {
				t.Errorf("metadata %.48q allow=%v: %+v", tc.v, tc.allow, got)
			}
			b, err := io.ReadAll(req.Body)
			req.Body.Close()
			if err != nil || string(b) != raw {
				t.Fatal("body changed")
			}
		}
	}
}

func TestXMLArgumentSeparation(t *testing.T) {
	a := New()
	dual := model.Site{Engines: model.Engines{Semantic: true, Coraza: true}}
	const xml = "application/xml"
	const raw = "<section><text>" + docReport + "</text></section>"
	plain := post("/draft", xml, raw)
	check := func(target model.Site, tc sample, path, value string, want bool) {
		t.Helper()
		r := tc.request()
		defer r.Body.Close()
		if got := a.VerifyCorazaXMLDocument(target, r, path, value); got != want {
			t.Errorf("XML %s %.50q: got %t want %t", path, tc.body, got, want)
		}
		if a.VerifyCorazaDocument(target, r, path, value) {
			t.Error("a node explained an ARGS finding")
		}
		data, err := io.ReadAll(r.Body)
		if err != nil || string(data) != tc.body {
			t.Fatal("replay changed")
		}
	}
	const path = "/section/text"
	check(dual, plain, path, docReport, true)
	for _, other := range []string{"/*", "section.text", "/section/Text", "/text", "", "json.section.text"} {
		check(dual, plain, other, docReport, false)
	}
	check(dual, plain, path, docReport+" ", false)
	check(dual, post("/draft", "text/xml", raw), path, docReport, false)
	check(dual, jsonPost("/draft", `{"section":{"text":"`+docReport+`"}}`), path, docReport, false)
	for _, bad := range []string{raw + "\n", " " + raw, strings.Replace(raw, "<text>", "<text> ", 1), strings.Replace(raw, "<text>", "<text >", 1), strings.Replace(raw, "</text>", "</text><more/>", 1)} {
		check(dual, post("/draft", xml, bad), path, docReport, false)
	}
	dual.SemanticEditors = []model.SemanticEditor{{Path: "/draft", Method: "POST", Source: "xml", Language: "sql", Field: path}}
	check(dual, plain, path, docReport, true)
	dual.SemanticEditors[0].Field = "/other"
	check(dual, plain, path, docReport, false)
}
