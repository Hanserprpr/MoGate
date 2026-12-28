//go:build cvecheck

package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"

	"mogate/internal/engine"
	"mogate/internal/model"
)

// Editor drafts are inert text. No database or template renderer is involved.
// Keep the order stable for IDs. Each draft travels over all five carriers.
var authoringSQL = [...]string{
	`SELECT sku, display_name, price FROM products ORDER BY price DESC LIMIT 25`,
	`select id, name from exhibitors where city = 'Montréal' and name like 'L''Atelier%'`,
	`SELECT team_id, SUM(hours) AS billable
FROM time_entries
WHERE work_day BETWEEN :start_date AND :end_date
GROUP BY team_id HAVING SUM(hours) >= 40`,
	`SELECT b.title, a.full_name
FROM books AS b INNER JOIN authors AS a ON b.author_id = a.id
WHERE b.language IN ('es', 'pt') ORDER BY a.full_name, b.title`,
	`SELECT c.name, COALESCE(SUM(i.balance), 0) AS outstanding
FROM clients c LEFT JOIN invoices i ON i.client_id = c.id
GROUP BY c.id, c.name`,
	`SELECT tracking_no, CASE state WHEN 'sent' THEN '已发货' WHEN 'received' THEN '已签收' ELSE '处理中' END AS "物流进度" FROM shipments`,
	`SELECT campaign, ROUND(100.0 * clicks / NULLIF(impressions, 0), 2) AS ctr_pct FROM daily_ads WHERE impressions > 0`,
	`SELECT p.id, p.label FROM projects p
WHERE EXISTS (SELECT 1 FROM tasks t WHERE t.project_id = p.id AND t.completed_at IS NULL)`,
	`SELECT store_id, revenue FROM store_totals WHERE revenue > (SELECT AVG(revenue) FROM store_totals)`,
	`SELECT 'East' AS region, amount FROM orders_east
UNION ALL
SELECT 'West' AS region, amount FROM orders_west
ORDER BY amount DESC`,
	`SELECT category, AVG(n) AS avg_items FROM (SELECT category, basket_id, COUNT(*) AS n FROM basket_items GROUP BY category, basket_id) AS counts GROUP BY category`,
	`WITH last_visit AS (
  SELECT patient_id, MAX(visited_on) AS last_seen FROM visits GROUP BY patient_id
)
SELECT patient_id, last_seen FROM last_visit WHERE last_seen < DATE '2025-01-01'`,
	`SELECT department, employee_no, ROW_NUMBER() OVER (
  PARTITION BY department ORDER BY hire_date, employee_no
) AS seniority FROM staff`,
	`SELECT date_trunc('hour', recorded_at AT TIME ZONE 'Europe/Paris') AS local_hour,
       AVG(temperature) FROM readings
WHERE recorded_at >= CURRENT_TIMESTAMP - INTERVAL '7 days' GROUP BY 1 ORDER BY 1`,
	`SELECT event_id, metadata ->> 'locale' AS locale FROM app_events WHERE metadata ->> 'platform' = 'tablet'`,
	`WITH RECURSIVE branches AS (
  SELECT id, name, 0 AS depth FROM offices WHERE parent_id IS NULL
  UNION ALL
  SELECT o.id, o.name, b.depth + 1 FROM offices o JOIN branches b ON o.parent_id = b.id
)
SELECT name, depth FROM branches ORDER BY depth, name`,
	`SELECT country, channel, SUM(net_sales) AS total FROM sales GROUP BY ROLLUP (country, channel)`,
	`SELECT DISTINCT tag FROM article_tags WHERE tag ILIKE $1 ORDER BY tag LIMIT $2 OFFSET $3`,
	`-- 月次レポート（返品を除く）
SELECT strftime('%Y-%m', sold_at) AS "月", COUNT(*) AS "販売数"
FROM receipts WHERE returned_at IS NULL GROUP BY 1 ORDER BY 1`,
	`SELECT warehouse_id,
       SUM(CASE WHEN units < reorder_point THEN 1 ELSE 0 END) AS low_stock,
       COUNT(*) AS lines
FROM inventory WHERE archived = FALSE GROUP BY warehouse_id`,
}

var authoringTemplates = [...]string{
	`您好，{{ customer.name }}，包裹 {{ shipment.number }} 已送达 {{ pickup.location }}，请在 {{ pickup.deadline }} 前领取。`,
	`Booking confirmation for ${guest.firstName}
Arrival: ${arrivalDate}
Departure: ${departureDate}
Room: ${roomType} × ${roomCount}`,
	`Bonjour {prenom}, votre rendez-vous du {date} à {heure} est confirmé. Merci d'arriver 10 minutes à l'avance.`,
	`{{#if member}}Welcome back, {{member.displayName}}!{{else}}Welcome! Sign up to save your favorites.{{/if}}`,
	`ご注文内容
{% for item in items %}・{{ item.name }} × {{ item.quantity }}
{% endfor %}合計：{{ total | number_format }} 円`,
	`{count, plural, =0 {Your inbox is empty.} one {You have one unread message.} other {You have # unread messages.}}`,
	`# Weekly update · {{ .Week }}
{{range .Projects}}- {{.Title}} ({{.Progress}}% complete)
{{else}}No active projects.
{{end}}`,
	`مرحبًا {{name}}، موعد رحلتك رقم {{flight}} هو {{time}} من البوابة {{gate}}.`,
	`{% if order.paid %}Pago recibido: {{ order.total | round: 2 }} €{% else %}Pendiente de pago{% endif %}
Referencia: {{ order.id }}`,
	`Dear {{ first_name | default: "reader" }},
Your subscription renews on {{ renews_at | date: "%d %B %Y" }}.
Thank you for reading!`,
	`[예약 안내] %1$s님, %2$s 공연은 %3$s에 시작합니다. 좌석은 %4$s입니다.`,
	`**{{ title }}**

{{ summary }}

[Read the full story]({{ article_url }}) · {{ reading_time }} min`,
	`<#list deliveries as stop>${stop?counter}. ${stop.city} — ${stop.eta}
</#list>Gute Fahrt!`,
	`Relatório de estoque
Produto;Quantidade;Preço
{{#products}}{{name}};{{quantity}};{{price}}
{{/products}}`,
	`{{#tickets}}[{{priority}}] {{subject}} — {{assignee.name}}
{{/tickets}}{{^tickets}}No tickets assigned.{{/tickets}}`,
	`Maintenance window: {start:%Y-%m-%d %H:%M}–{end:%H:%M} UTC. Expected availability: {uptime:.2%}.`,
	`尊敬的【姓名】：
本期应付金额为 ￥【应付金额】，请于【到期日】前完成付款。如已支付，请忽略此提醒。`,
	`BEGIN:VEVENT
SUMMARY:{{event.title}}
DTSTART:{{event.start}}
DTEND:{{event.end}}
LOCATION:{{event.room}}
END:VEVENT`,
	`#if($survey.open)
Hi $recipient.name, please rate your visit to $branch.name from 1 to 5.
#else
Thanks for participating!
#end`,
	`{% for region in regions %}
{{ region.name | upper }}
{% for shop in region.shops %}  {{ loop.index }}. {{ shop.name }} — {{ shop.sales | round(2) }}
{% else %}  No stores reporting
{% endfor %}{% endfor %}`,
}

const authoringHost = "editor.example.test"

func authoringRequest(t *testing.T, carrier, content string) (*http.Request, []byte) {
	t.Helper()
	method, target := http.MethodPost, "/draft"
	var body bytes.Buffer
	var mediaType string
	draft := struct {
		XMLName xml.Name `json:"-" xml:"draft"`
		Content string   `json:"content" xml:"content"`
	}{Content: content}
	switch carrier {
	case "query":
		method = http.MethodGet
		target += "?" + url.Values{"content": {content}}.Encode()
	case "json":
		mediaType = "application/json"
		if err := json.NewEncoder(&body).Encode(draft); err != nil {
			t.Fatal("cannot encode JSON draft")
		}
	case "form":
		mediaType = "application/x-www-form-urlencoded"
		body.WriteString(url.Values{"content": {content}}.Encode())
	case "xml":
		mediaType = "application/xml"
		if err := xml.NewEncoder(&body).Encode(draft); err != nil {
			t.Fatal("cannot encode XML draft")
		}
	case "multipart":
		w := multipart.NewWriter(&body)
		if w.SetBoundary("MoGateAuthoringBoundary01") != nil || w.WriteField("content", content) != nil || w.Close() != nil {
			t.Fatal("cannot encode multipart draft")
		}
		mediaType = w.FormDataContentType()
	default:
		t.Fatal("unknown carrier")
	}
	want := bytes.Clone(body.Bytes())
	req := httptest.NewRequest(method, target, &body)
	req.Host = authoringHost
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	if mediaType != "" {
		req.Header.Set("Content-Type", mediaType)
		req.Header.Set("Content-Length", strconv.FormatInt(req.ContentLength, 10))
	}
	return req, want
}

// Record decisions without asserting which drafts a policy should allow.
// Inspect must leave the request intact regardless of the decision.
func TestSemanticAuthoring(t *testing.T) {
	carriers := [...]string{"query", "json", "form", "xml", "multipart"}
	for _, mode := range []struct {
		name string
		dual bool
		pl   int
	}{{"semantic", false, 1}, {"dual-pl1", true, 1}, {"dual-pl2", true, 2}} {
		t.Run(mode.name, func(t *testing.T) {
			site := model.Site{
				ID: "authoring", Domains: []string{authoringHost}, Enabled: true, Mode: "protect",
				Engines: model.Engines{Semantic: true, Coraza: mode.dual},
			}
			policy := model.Policy{
				Sites:    []model.Site{site},
				Semantic: model.DefaultSemanticConfig(),
				Coraza:   model.CorazaConfig{Enabled: mode.dual, ParanoiaLevel: mode.pl, AnomalyThreshold: 5},
			}
			policy.Semantic.Enabled = true
			p := engine.New()
			defer p.Close()
			if err := p.Reload(policy); err != nil {
				t.Fatalf("load policy: %v", err)
			}
			if mode.dual && p.CorazaRuleCount() == 0 {
				t.Fatal("dual mode loaded no CRS rules")
			}
			for _, group := range []struct {
				prefix, category string
				samples          []string
			}{{"S", "sql", authoringSQL[:]}, {"T", "template", authoringTemplates[:]}} {
				if len(group.samples) != 20 {
					t.Fatal("expected 20 drafts per category")
				}
				for i, content := range group.samples {
					id := fmt.Sprintf("%s%02d", group.prefix, i+1)
					for _, carrier := range carriers {
						req, want := authoringRequest(t, carrier, content)
						wantURI, wantLength := req.RequestURI, int64(len(want))
						if req.ContentLength != wantLength {
							t.Fatalf("id=%s carrier=%s invalid request fixture", id, carrier)
						}
						v := p.Inspect(site, req, "192.0.2.1")
						if req.Body == nil {
							t.Fatalf("id=%s carrier=%s body removed", id, carrier)
						}
						got, err := io.ReadAll(req.Body)
						closeErr := req.Body.Close()
						if err != nil || closeErr != nil || !bytes.Equal(got, want) || req.ContentLength != wantLength ||
							req.RequestURI != wantURI || req.URL.RequestURI() != wantURI {
							t.Errorf("id=%s carrier=%s request replay mismatch", id, carrier)
						}
						t.Logf("AUTHORING id=%s mode=%s carrier=%s category=%s action=%s engine=%s ruleID=%s",
							id, mode.name, carrier, group.category, cmp.Or(v.Action, "allow"), cmp.Or(v.Engine, "-"), cmp.Or(v.RuleID, "-"))
					}
				}
			}
		})
	}
}
