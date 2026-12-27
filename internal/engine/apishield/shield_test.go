package apishield

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"mogate/internal/model"
)

func TestSchemaRoutesAndScopes(t *testing.T) {
	s := model.APISchema{SiteID: "a", Enabled: true, StrictMode: true, RawSpec: `{"openapi":"3.0.3","paths":{"/api/users/{userId}":{"parameters":[],"get":{}},"/v2/books/{id}":{"post":{}}}}`}
	if err := Parse(&s); err != nil || len(s.Routes) != 2 || s.Routes[0].Path != "/api/users/:id" {
		t.Fatal(s, err)
	}
	h, err := Compile([]model.APISchema{s})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ method, p, action string }{
		{"GET", "/api/users/42", ""}, {"GET", "/api/users/alice", ""}, {"POST", "/api/users/42", "block"}, {"GET", "/api/users/", "block"},
		{"GET", "/api/unlisted", "block"}, {"POST", "/v2/books/b", ""}, {"GET", "/v2/books/b", "block"}, {"GET", "/static/app.js", ""}, {"GET", "//api/hidden", "block"},
	} {
		r := httptest.NewRequest(tc.method, tc.p, nil)
		if v := h.Detect(model.Site{ID: "a"}, r, "", nil); v.Action != tc.action {
			t.Error(tc, v)
		}
		if v := h.Detect(model.Site{ID: "b"}, r, "", nil); v.Action != "" {
			t.Fatal("cross-site policy", v)
		}
	}
	for _, bad := range []model.APISchema{{RawSpec: "invalid"}, {RawSpec: `{"openapi":"2.0","paths":{}}`}, {Routes: []model.APIRoute{{Method: "GET", Path: "missing-slash"}}}, {Action: "allow"}} {
		if Parse(&bad) == nil {
			t.Fatal("accepted invalid schema", bad)
		}
	}
}

func TestBoundedInventory(t *testing.T) {
	var reg Registry
	site := model.Site{ID: "a", Name: "Books"}
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			for i := range 100 {
				reg.Record(site, "GET", fmt.Sprintf("/api/users/%d", i), 200, false)
				reg.Record(site, "GET", "/api/users/550e8400-e29b-41d4-a716-446655440000", 403, true)
			}
		})
	}
	wg.Wait()
	entries, n := reg.List(nil, "a", "users", false)
	if n != 1 || len(entries) != 1 || entries[0].Requests != 2000 || entries[0].Blocked != 1000 || entries[0].PathTemplate != "/api/users/:id" {
		t.Fatal(entries, n)
	}
	for i := range maxEndpoints + 50 {
		reg.Record(site, "GET", fmt.Sprintf("/item-%d", i), 200, false)
	}
	reg.Record(site, "GET", "/"+strings.Repeat("x", maxPath), 200, false)
	reg.Record(model.Site{ID: "b"}, "GET", "/other", 200, false)
	entries, _ = reg.List(nil, "", "", false)
	if len(entries) != maxEndpoints+1 {
		t.Fatal(len(entries))
	}
	reg.Retain([]model.Site{{ID: "b"}})
	entries, _ = reg.List(nil, "", "", false)
	if len(entries) != 1 {
		t.Fatal(len(entries))
	}
}
