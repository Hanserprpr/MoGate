package engine

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"mogate/internal/model"
)

const thaiSearch = "เหยื่อ กําจัด ปลวก ซื้อ ได้ ที่ไหน"

func TestUnicodeSQLReview(t *testing.T) {
	p := New()
	defer p.Close()
	policy := model.Policy{Semantic: model.DefaultSemanticConfig(), Coraza: model.CorazaConfig{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5}}
	site := model.Site{ID: "local", Engines: model.Engines{Coraza: true, Semantic: true}}
	reload := func() {
		t.Helper()
		if err := p.Reload(policy); err != nil {
			t.Fatal(err)
		}
	}
	reload()
	check := func(method, path, raw string, change func(*http.Request), block bool) {
		t.Helper()
		var body string
		if method == "POST" {
			body = raw
		} else {
			path += "?" + raw
		}
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("User-Agent", "Mozilla/5.0")
		r.Header.Set("Accept", "*/*")
		if method == "POST" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Content-Length", strconv.Itoa(len(body)))
		}
		if change != nil {
			change(r)
		}
		before, from := r.URL.RequestURI(), r.Header.Get("From")
		v := p.Inspect(site, r, "192.0.2.10")
		if block && (v.Action != "block" || v.StatusCode != 403) || !block && v.Action != "" {
			t.Errorf("%s %s want block=%t got %s %s %s", method, path, block, v.Action, v.Engine, v.RuleID)
		}
		if got, err := io.ReadAll(r.Body); err != nil || string(got) != body || before != r.URL.RequestURI() || from != r.Header.Get("From") {
			t.Fatal("review changed request")
		}
	}
	raw := "term=" + url.QueryEscape(thaiSearch)
	check("GET", "/search/index.php", "q="+url.QueryEscape(thaiSearch), func(r *http.Request) {
		r.Header.Set("User-Agent", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm) Chrome/116.0.1938.76 Safari/537.36")
	}, false)
	// Distinct clients and paths must get the same review. Keep the original
	// contact header intact, and ensure Coraza alone still detects the collision.
	const numbered = "ถ้าขับรถที่ความเร็ว 244 กิโลเมตรระยะเบรคคันหลังคันหน้าเท่าไหร่"
	contact := func(r *http.Request) {
		r.Header.Set("From", "catalog.team(at)example.org")
		r.Header.Set("User-Agent", "CatalogReader/1.0")
	}
	for _, method := range []string{"GET", "HEAD", "POST"} {
		for _, text := range []string{thaiSearch, numbered, "كم من حسرات في بطون المقابر"} {
			values := "phrase=" + url.QueryEscape(text)
			site.Engines.Semantic = false
			check(method, "/library", values, contact, true)
			site.Engines.Semantic = true
			check(method, "/library", values, contact, false)
		}
	}
	for _, alter := range []func(*http.Request){
		func(r *http.Request) { r.Header.Add("From", "second(at)example.org") },
		func(r *http.Request) { r.Header.Set("From", "catalog%28at%29example.org") },
		func(r *http.Request) { r.Header.Set("From", "catalog(at)example.org;") },
		func(r *http.Request) { r.Header.Set("From", "sqlmap(at)example.org") },
		func(r *http.Request) { r.Header.Set("X-Contact", "other(at)example.org") },
		func(r *http.Request) { r.Header.Set("Referer", "1 OR 1=1") },
	} {
		check("GET", "/library", raw, func(r *http.Request) { contact(r); alter(r) }, true)
	}
	check("GET", "/library", "phrase="+url.QueryEscape(numbered), nil, false)
	check("GET", "/library", "phrase="+url.QueryEscape(numbered+" OR 1=1"), contact, true)
	check("GET", "/library", "phrase="+url.QueryEscape(numbered)+"&item=1+OR+1%3D1", contact, true)
	for _, method := range []string{"GET", "POST"} {
		for _, words := range []string{thaiSearch, "की दुकान कहाँ"} {
			values := "word=" + url.QueryEscape(words) + "&page=2"
			site.Engines.Semantic = false
			check(method, "/catalog", values, nil, true)
			site.Engines.Semantic = true
			check(method, "/catalog", values, nil, false)
		}
		for _, suffix := range []string{"&term=books", "&Term=books", "&x=%00", "&item=1+OR+1%3D1", "&another=" + url.QueryEscape(thaiSearch), "&x=" + url.QueryEscape("<script>alert(1)</script>")} {
			check(method, "/catalog", raw+suffix, nil, true)
		}
		for _, extra := range []string{" OR 1=1", "' OR TRUE --", " UNION SELECT 1", "; DROP TABLE t", " AND SLEEP(1)"} {
			check(method, "/catalog", raw+url.QueryEscape(extra), nil, true)
		}
		check(method, "/catalog", raw, func(r *http.Request) { r.Header.Set("Referer", "1 OR 1=1") }, true)
	}
	check("GET", "/catalog", raw, func(r *http.Request) { r.RequestURI = "/different?" + raw }, true)
	check("GET", "/catalog", raw, func(r *http.Request) { r.Header.Set("User-Agent", "sqlmap/1.7") }, true)
	for _, disable := range []func(*model.SemanticConfig){
		func(c *model.SemanticConfig) { c.VerifyCorazaFP = false },
		func(c *model.SemanticConfig) { c.SQLi = false },
		func(c *model.SemanticConfig) { c.Mode = "observe" },
	} {
		policy.Semantic = model.DefaultSemanticConfig()
		disable(&policy.Semantic)
		reload()
		check("GET", "/catalog", raw, nil, true)
	}
}
