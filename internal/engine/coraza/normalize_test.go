package coraza

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNormalizeURILayers(t *testing.T) {
	for _, tc := range []struct {
		raw, normalized string
		nul             bool
	}{
		{"/api?q=%25253Ctag%25253E", "/api?q=%3Ctag%3E", false},
		{"/%25%32%35%33%43?x=%25%33C%2526%253d", "/%3C?x=%3C%26%3d", false},
		{"/%E4%B8%AD?q=50%25+off&msg=%%%", "/%E4%B8%AD?q=50%25+off&msg=%%%", false},
		{"/%25E4%25B8%25AD?q=%25", "/%E4%B8%AD?q=%25", false},
		{"/%2525253c", "/%253c", false},
		{"/a%2500b", "/a%00b", true},
		{"/a%252500b", "/a%00b", true},
		{"/a\x00b", "/a\x00b", true},
	} {
		got, nul := normalizeURI(tc.raw)
		if got != tc.normalized || nul != tc.nul {
			t.Errorf("%q => %q, %t", tc.raw, got, nul)
		}
	}
}

func TestEvasionInspectionAndReplay(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	for _, tc := range []struct {
		uri   string
		block bool
	}{
		{"/%252e%252e%252fetc/passwd", true},
		{"/shop?q=%25253Cscript%25253Ealert(1)%25253C%25252Fscript%25253E", true},
		{"/shop?q=1%252520OR%2525202%25253D2", true},
		{"/shop?q=foo%00.txt", true},
		{"/shop?q=foo%25%30%30.txt", true},
		{"/shop?q=%E4%B8%AD%E6%96%87", false},
		{"/shop?q=%25E4%25B8%25AD", false},
		{"/shop?q=50%25+off", false},
		{"/shop?q=hello%2520world", false},
	} {
		t.Run(tc.uri, func(t *testing.T) {
			const body = "name=visitor"
			r := httptest.NewRequest("POST", tc.uri, strings.NewReader(body))
			r.Header.Set("User-Agent", "Browser")
			r.Header.Set("Accept", "*/*")
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Content-Length", "12")
			got := a.Detect(site, r, client, nil)
			if (got.Action == "block") != tc.block {
				t.Errorf("got %+v", got)
			}
			b, err := io.ReadAll(r.Body)
			if err != nil || string(b) != body || r.RequestURI != tc.uri || r.URL.RequestURI() != tc.uri {
				t.Errorf("upstream request modified: %s %s %q %v", r.RequestURI, r.URL.RequestURI(), b, err)
			}
		})
	}
}
