package coraza

import (
	"net/http"
	"testing"

	"mogate/internal/model"
)

func TestUnicodeRequiresIsolatedTransformation(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	target := site
	target.Engines.Semantic = true
	const words = "की दुकान कहाँ"
	calls := 0
	a.SetDocumentChecks(DocumentChecks{
		Verify: func(model.Site, *http.Request, []DocumentMatch) bool { return false },
		UnicodeText: func(_ model.Site, r *http.Request, key, value string) bool {
			calls++
			if key != "q" || value != words || r.URL.Query().Get(key) != value {
				t.Fatal("missing original argument")
			}
			return true
		},
	})
	if v := a.Detect(target, query(words), client, nil); v.Action != "" || calls != 1 {
		t.Fatalf("no isolated review: %s calls=%d", v.RuleID, calls)
	}
	for _, s := range []string{"1 OR 2=2", "1 OR 2=2 " + words, words + " UNION SELECT 1"} {
		if v := a.Detect(target, query(s), client, nil); v.Action != "block" || calls != 1 {
			t.Fatalf("unexpected review: %s calls=%d", v.RuleID, calls)
		}
	}
	for _, mutate := range []func(*http.Request){
		func(r *http.Request) { r.Header.Set("Referer", "1 OR 2=2") },
		func(r *http.Request) { r.Header.Set("User-Agent", "sqlmap/1.7") },
		func(r *http.Request) { r.RequestURI += "&q=more" },
		func(r *http.Request) { r.RequestURI += "&x=" + r.URL.RawQuery[2:] },
	} {
		r := query(words)
		mutate(r)
		if v := a.Detect(target, r, client, nil); v.Action != "block" || calls != 1 {
			t.Fatalf("ambiguous contribution: %s calls=%d", v.RuleID, calls)
		}
	}
	higher := config
	higher.ParanoiaLevel = 2
	load(t, &a, higher)
	if v := a.Detect(target, query(words), client, nil); v.Action != "block" || calls != 1 {
		t.Fatal("higher paranoia review")
	}
}
