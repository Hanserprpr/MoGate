//go:build cvecheck

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"mogate/internal/engine/semantic"
	"mogate/internal/model"
)

// One operation is one standalone Detect call. Build request bodies outside
// the timer so a previous inspection can never supply a cached replay prefix.
func BenchmarkSemanticRequestCost(b *testing.B) {
	engine := semantic.New()
	plain := model.Site{Engines: model.Engines{Semantic: true}}
	var bound model.Site
	// On the baseline the unknown editor list is ignored.
	if err := json.Unmarshal([]byte(`{
		"engines":{"semantic":true,"coraza":false},
		"semantic_editors":[
			{"method":"POST","path":"/reports/edit","source":"json","field":"/draft/query","language":"sql"},
			{"method":"POST","path":"/messages/edit","source":"form","field":"content","language":"template"}
		]
	}`), &bound); err != nil {
		b.Fatal(err)
	}

	type input struct {
		head *http.Request
		body string
	}
	makeInput := func(method, path, media, body string) input {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Accept", "application/json")
		if media != "" {
			req.Header.Set("Content-Type", media)
		}
		req.ContentLength = int64(len(body))
		return input{req, body}
	}
	rest := makeInput("GET", "/api/items?section=desks&page=3&limit=25", "", "")
	prose := makeInput("POST", "/api/feedback", "text/plain; charset=utf-8",
		"Please confirm the booking for 4 people on Monday at 18:30.\n请保留靠窗座位，谢谢。")
	order := makeInput("POST", "/api/orders", "application/json",
		`{"cart":[{"sku":"A-482","qty":2},{"sku":"B-310","qty":1}],"pickup":{"city":"杭州市","time":"15:30"},"note":"Please pack both items together.","gift":false}`)
	sql := makeInput("POST", "/reports/edit", "application/json",
		`{"draft":{"query":"SELECT o.number, s.region FROM orders AS o JOIN shops AS s ON o.shop_id = s.id"},"revision":8}`)
	template := makeInput("POST", "/messages/edit", "application/x-www-form-urlencoded",
		"content="+url.QueryEscape("Hello {{ upper .recipient }}, your reservation is for {{ .day }}.")+"&locale=en")
	// Fixed 20-request cycle: 60% GET, 15% prose, 15% orders, 5% each editor.
	mixed := []input{
		rest, rest, order, rest, prose, rest, rest, sql, rest, order,
		rest, prose, rest, rest, template, rest, order, rest, prose, rest,
	}
	for _, workload := range []struct {
		name  string
		cycle []input
	}{
		{"REST", []input{rest}},
		{"Prose", []input{prose}},
		{"JSON", []input{order}},
		{"SQL", []input{sql}},
		{"Template", []input{template}},
		{"Mixed", mixed},
	} {
		for _, mode := range []struct {
			name string
			site model.Site
		}{{"plain", plain}, {"bound", bound}} {
			b.Run(workload.name+"/"+mode.name, func(b *testing.B) {
				b.StopTimer()
				batch := make([]http.Request, 200)
				b.ReportAllocs()
				b.ResetTimer()
				for done := 0; done < b.N; {
					n := min(len(batch), b.N-done)
					for i := range n {
						item := workload.cycle[(done+i)%len(workload.cycle)]
						// Detect only reads the shared URL and request headers.
						batch[i] = *item.head
						batch[i].Body = http.NoBody
						if item.body != "" {
							batch[i].Body = io.NopCloser(strings.NewReader(item.body))
						}
					}
					b.StartTimer()
					for i := range n {
						engine.Detect(mode.site, &batch[i], "", nil)
					}
					b.StopTimer()
					for i := range n {
						batch[i].Body.Close()
					}
					done += n
				}
			})
		}
	}
}
