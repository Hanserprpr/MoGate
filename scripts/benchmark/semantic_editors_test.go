//go:build cvecheck

package main

import (
	"encoding/json"
	"io"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"mogate/internal/engine/semantic"
	"mogate/internal/model"
)

// This is an offline workload, not a set of exploit reproductions. Nothing is
// submitted to a server, evaluated by a template renderer or sent to a database.
// The older model ignores semantic_editors, so both modes also run on the baseline.
const editorEvalBindings = `{
  "engines":{"semantic":true,"coraza":false},
  "semantic_editors":[
    {"method":"POST","path":"/insights/drafts","source":"json","field":"/draft/text","language":"sql"},
    {"method":"GET","path":"/insights/quick","source":"query","field":"statement","language":"sql"},
    {"method":"PUT","path":"/insights/exchange","source":"xml","field":"/report/statement","language":"sql"},
    {"method":"POST","path":"/letters/new","source":"form","field":"message","language":"template"},
    {"method":"PATCH","path":"/letters/draft","source":"json","field":"/draft/text","language":"template"},
    {"method":"POST","path":"/letters/import","source":"multipart","field":"message","language":"template"}
  ]
}`

type editorEvalRequest struct {
	id, method, path, media, body string
}

type editorEvalGroup struct {
	name   string
	benign bool
	cases  []editorEvalRequest
}

func editorEvalCases(t *testing.T) []editorEvalGroup {
	t.Helper()
	quoted := func(v string) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	note := func(id, v string) editorEvalRequest {
		return editorEvalRequest{id, "POST", "/workroom/notes", "application/json", `{"text":` + quoted(v) + `}`}
	}
	search := func(id, v string) editorEvalRequest {
		return editorEvalRequest{id, "GET", "/workroom/search?q=" + url.QueryEscape(v), "", ""}
	}
	sql := func(id, v string) editorEvalRequest {
		return editorEvalRequest{id, "POST", "/insights/drafts", "application/json", `{"draft":{"text":` + quoted(v) + `}}`}
	}
	quick := func(id, v string) editorEvalRequest {
		return editorEvalRequest{id, "GET", "/insights/quick?statement=" + url.QueryEscape(v), "", ""}
	}
	exchange := func(id, v string) editorEvalRequest {
		// Only simple text without XML metacharacters is used in this carrier.
		return editorEvalRequest{id, "PUT", "/insights/exchange", "application/xml", "<report><statement>" + v + "</statement></report>"}
	}
	letter := func(id, v string) editorEvalRequest {
		return editorEvalRequest{id, "POST", "/letters/new", "application/x-www-form-urlencoded", "message=" + url.QueryEscape(v)}
	}
	draft := func(id, v string) editorEvalRequest {
		return editorEvalRequest{id, "PATCH", "/letters/draft", "application/json", `{"draft":{"text":` + quoted(v) + `}}`}
	}
	upload := func(id, v string) editorEvalRequest {
		return editorEvalRequest{id, "POST", "/letters/import", "multipart/form-data; boundary=letterFile",
			"--letterFile\r\nContent-Disposition: form-data; name=\"message\"\r\n\r\n" + v + "\r\n--letterFile--\r\n"}
	}

	// In the last group the text is deliberately moved outside its configured
	// scope. Count signals there independently of the everyday false-block rate.
	const columnList = "SELECT aisle, shelf FROM floor_plan"
	const heading = "{{ upper .section }}"
	return []editorEvalGroup{
		{"ordinary", true, []editorEvalRequest{
			note("en-meeting", "Select two mornings from the suggested list before Friday."),
			note("en-draft", "Please select one sketch from the shared folder for our next review."),
			search("en-menu", "How do I select multiple photos from the timeline?"),
			note("en-shipping", "Select parcel size from the menu, then print a label."),
			search("en-keyboard", "select all from this page"),
			note("en-schedule", "We'll meet by platform 4 at 8:15, rain or shine."),
			note("zh-return", "请从最近两个月的订单中选一件，注明“尺寸不合适”即可。"),
			search("zh-class", "七年级数学 3×(5+2) 练习题 附讲解"),
			note("zh-support", "界面上找不到 Select from library 这个选项，该怎么处理？"),
			note("ja-train", "明日の予約を新宿発から東京発に変更できますか？"),
			search("ja-stationery", "ノート A5 方眼 3冊セット"),
			note("es-venue", "Elige una fecha de la lista para reservar el salón."),
			search("fr-book", "L'art de la pâtisserie : recettes d'automne"),
			note("ar-payment", "هل وصلت فاتورة شهر أغسطس؟ أحتاج نسخة من فضلك."),
			note("ru-delivery", "Заберу заказ после 18:30, подъезд № 2."),
			search("ko-supplies", "사무실용 무선 키보드 및 마우스"),
			note("hi-travel", "मेरी ट्रेन सुबह साढ़े छह बजे पहुँचती है।"),
			note("de-table", "Könnten wir zwei Plätze am Fenster für Sonntag reservieren?"),
			search("pt-route", "São Luís → Belém | horários e preços"),
			note("tr-order", "İki kahve, biri şekersiz olsun lütfen."),
			note("markdown", "## Draft agenda\n- Review Q1 & Q2\n- [ ] Assign a host\n- [x] Book room 3"),
			search("gear", "3/8-inch socket + 1/4-inch adapter"),
			note("spreadsheet", "The summary cell should read =SUM(D2:D14) / 12."),
			note("design", "Try a lighter shade (#88ccff) for hover, with 8px padding. 🌦️"),
		}},
		{"sql", true, []editorEvalRequest{
			sql("inventory", "SELECT designation, available FROM warehouse_stock"),
			quick("catalog", "SELECT sku FROM seasonal_catalog WHERE season = 'spring'"),
			exchange("roster", "SELECT musician, instrument FROM ensemble"),
			sql("shipment", "SELECT p.code, d.town FROM parcels AS p JOIN depots AS d ON p.depot_id = d.id"),
			quick("seating", "SELECT h.label, s.row_num FROM halls h LEFT JOIN seating s ON h.id = s.hall_id"),
			sql("tier", "SELECT CASE rank_code WHEN 2 THEN 'silver' ELSE 'standard' END AS tier FROM entrants"),
			sql("stock-label", "CASE WHEN in_stock > 0 THEN 'available' ELSE 'backorder' END"),
			exchange("subtable", "SELECT t.surname FROM (SELECT surname FROM orchestra) AS t"),
			sql("attendance", "SELECT studio, COUNT(*) AS pupils FROM attendance GROUP BY studio"),
			quick("pagination", "SELECT title FROM journals ORDER BY published_at DESC LIMIT 25 OFFSET 50"),
			sql("distinct", "SELECT DISTINCT neighborhood FROM stops ORDER BY neighborhood"),
			sql("subtotal", "SELECT quantity * unit_cost AS subtotal FROM basket_lines"),
			sql("with-clause", "WITH current_month AS (SELECT store, units FROM deliveries) SELECT store FROM current_month"),
			quick("window", "SELECT ROW_NUMBER() OVER (ORDER BY lap_time) AS place, runner FROM finishers"),
			sql("formatting", "SELECT\n  code,\n  title\nFROM reading_list\nWHERE section = 'poetry';"),
			sql("localization", "SELECT district FROM delivery_areas WHERE city = '嘉兴'"),
		}},
		{"template", true, []editorEvalRequest{
			letter("welcome", "Welcome back, {{ .member.name }}!"),
			draft("address", "收件人 {{ account.contact }}，请确认配送地址。"),
			upload("event-title", "See you at {{ .venue }} on {{ .day }}."),
			letter("uppercase", "Boarding area: {{ upper .gate }}"),
			draft("lowercase", "{{ lower .department }} / {{ .floor }}"),
			upload("title-format", "Here is your {{ title .report }} summary."),
			letter("pipeline", "{{ .customer | upper }}, your order is ready."),
			draft("trim-space", "Invoice for {{- .company -}}"),
			upload("paragraphs", "{{ .greeting }}\n\nYour visit is on {{ .date }}.\n\n{{ .signatureLine }}"),
			letter("jinja-default", "Hello {{ visitor.name | default('guest') }}"),
			draft("format-number", `Total: {{ printf "%.2f" .amount }} EUR`),
			letter("conditional", "{{ if .paid }}Receipt{{ else }}Reminder{{ end }}"),
			draft("loop", "{{ range .talks }}• {{ .name }}\n{{ end }}"),
			upload("interpolation", "Bonjour, ${traveler.firstName} !"),
			letter("calendar", "Next billing month: {{ date_format(invoice.due, 'MMMM') }}"),
			draft("sections", "{{#items}}{{name}} × {{quantity}}\n{{/items}}"),
		}},
		{"structure", false, []editorEvalRequest{
			sql("two-statements", "SELECT 18; SELECT 26"),
			quick("union", "SELECT 38 UNION ALL SELECT 64"),
			exchange("constant-filter", "SELECT 29 FROM calendar_grid WHERE 27 = 27"),
			sql("comment", "SELECT 39 /* note */ FROM scratch_pad"),
			quick("constant-or", "SELECT 5 FROM fixture_grid WHERE 8 = 9 OR 10 = 10"),
			sql("nested-constant", "SELECT (SELECT 17) AS marker FROM blank_rows"),
			draft("arithmetic", "{{ 13 * 11 }}"),
			letter("calculation", "${27 + 46}"),
			upload("nested-math", "{{ (6 + 8) * 12 }}"),
			draft("comparison", "{{ 31 > 27 }}"),
			letter("mixed", "Ticket {{ .number }} costs {{ 8 * 18 }} credits"),
			upload("hash-expression", "#{16 * 12}"),
		}},
		{"offscope", false, []editorEvalRequest{
			note("unrelated-note", columnList),
			letter("sql-as-template", columnList),
			sql("template-as-sql", heading),
			{"other-method", "PUT", "/insights/drafts", "application/json", `{"draft":{"text":` + quoted(columnList) + `}}`},
			{"other-path", "POST", "/insights/drafts/archive", "application/json", `{"draft":{"text":` + quoted(columnList) + `}}`},
			{"other-source", "POST", "/letters/new", "application/json", `{"message":` + quoted(heading) + `}`},
			{"other-parent", "POST", "/insights/drafts", "application/json", `{"history":{"text":` + quoted(columnList) + `}}`},
			{"other-key", "GET", "/insights/quick?subtitle=" + url.QueryEscape(columnList), "", ""},
			{"sibling", "POST", "/insights/drafts", "application/json", `{"draft":{"text":"Q3","description":` + quoted(columnList) + `}}`},
			{"second-source", "POST", "/letters/new?message=" + url.QueryEscape(heading), "application/x-www-form-urlencoded", "message=Draft"},
			{"double-key", "GET", "/insights/quick?statement=" + url.QueryEscape(columnList) + "&statement=Draft", "", ""},
			{"key-case", "POST", "/letters/new", "application/x-www-form-urlencoded", "Message=" + url.QueryEscape(heading)},
		}},
	}
}

// Keep per-case results visible even when there is no signal. The structural
// controls are inert text, not claims about vulnerability coverage.
func TestSemanticEditorEvaluation(t *testing.T) {
	engine := semantic.New()
	groups := editorEvalCases(t)
	plain := model.Site{Engines: model.Engines{Semantic: true}}
	var bound model.Site
	if err := json.Unmarshal([]byte(editorEvalBindings), &bound); err != nil {
		t.Fatal(err)
	}
	if !bound.Engines.Semantic || bound.Engines.Coraza {
		t.Fatal("expected standalone semantic engine")
	}
	defaultRules := make(map[string]string)
	for _, mode := range []struct {
		name string
		site model.Site
	}{{"plain", plain}, {"bound", bound}} {
		for _, group := range groups {
			metric := "signals"
			if group.benign {
				metric = "false_blocks"
			}
			hits := 0
			for _, tc := range group.cases {
				label := group.name + "/" + tc.id
				req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
				if tc.media != "" {
					req.Header.Set("Content-Type", tc.media)
				}
				verdict := engine.Detect(mode.site, req, "", nil)
				got, err := io.ReadAll(req.Body)
				req.Body.Close()
				if err != nil || string(got) != tc.body || req.URL.RequestURI() != tc.path {
					t.Fatalf("%s %s: request changed during inspection, err %v", mode.name, label, err)
				}
				rule := verdict.RuleID
				if rule != "" {
					if verdict.Action != "block" {
						t.Fatalf("%s %s: unexpected action %q", mode.name, label, verdict.Action)
					}
					hits++
				} else {
					rule = "-"
				}
				t.Logf("editor_case mode=%s case=%s rule=%s", mode.name, label, rule)
				if mode.name == "plain" {
					if _, exists := defaultRules[label]; exists {
						t.Fatalf("duplicate case %s", label)
					}
					defaultRules[label] = rule
				} else if group.name == "offscope" && rule != defaultRules[label] {
					t.Errorf("binding changed off-scope result for %s from %s to %s", label, defaultRules[label], rule)
				}
			}
			t.Logf("editor_eval mode=%s group=%s %s=%d/%d", mode.name, group.name, metric, hits, len(group.cases))
		}
	}
}
