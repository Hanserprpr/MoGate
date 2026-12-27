package coraza

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestFocusedProbes(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	body := func(media, value string) *http.Request {
		r := httptest.NewRequest("POST", "/preview", strings.NewReader(value))
		r.Header.Set("Content-Type", media)
		r.Header.Set("User-Agent", "Browser")
		r.Header.Set("Accept", "*/*")
		return r
	}
	for _, value := range []string{"{{7*7}}", "${7*7}", "#{7*7}"} {
		for _, r := range []*http.Request{query(value), body("text/plain", value), body("application/x-www-form-urlencoded", "content="+url.QueryEscape(value)), body("application/json", `{"q":"`+value+`"}`)} {
			if v := a.Detect(site, r, client, nil); v.StatusCode != 403 || v.AttackType != "SSTI" {
				t.Errorf("%q %+v", value, v)
			}
			if v := a.Detect(site, r, client, func(id string) bool { return id == "200004" }); v.RuleID == "200004" || value == "{{7*7}}" && r.Header.Get("Content-Type") != "text/plain" && v.Action != "" {
				t.Errorf("exception: %+v", v)
			}
		}
	}
	for _, r := range []*http.Request{query("{{.Name}}"), body("application/json", `{"template":"{{ .Title }}","data":{"q":7}}`)} {
		if v := a.Detect(site, r, client, nil); v.Action != "" {
			t.Errorf("benign template: %+v", v)
		}
	}
	r := body("application/xml", `<!DOCTYPE test SYSTEM "https://example.invalid/test.dtd"><test/>`)
	if v := a.Detect(site, r, client, nil); v.StatusCode != 403 || v.AttackType != "XXE" {
		t.Fatal(v)
	}
	if v := a.Detect(site, r, client, func(id string) bool { return id == "xxe-external-dtd" }); v.Action != "" {
		t.Fatal(v)
	}
}
