package api

import (
	"slices"
	"testing"
)

func TestTrapSettings(t *testing.T) {
	f := setup(t)
	const path = "/sites/site-1"
	check := func(site map[string]any, mode string, paths ...string) {
		t.Helper()
		traps := site["traps"].(map[string]any)
		var got []string
		for _, p := range traps["paths"].([]any) {
			got = append(got, p.(string))
		}
		if traps["mode"] != mode || len(paths) > 0 && !slices.Equal(got, paths) || len(got) == 0 {
			t.Fatal(traps)
		}
	}
	stored := func() map[string]any { return f.call("GET", "/sites", "", 200)["items"].([]any)[0].(map[string]any) }
	check(stored(), "off")
	f.probe("/only-a-trap", 200)
	check(f.call("PUT", path, `{"mode":"protect","traps":{"mode":"block","paths":["/Only-A-Trap","/old/"]}}`, 200), "block", "/only-a-trap", "/old/")
	f.probe("/only-a-trap", 403)
	f.probe("/old/x", 403)
	f.probe("/ok", 200)
	// Rejected edits must leave both the stored and the running list alone.
	for _, body := range []string{`{"mode":"on"}`, `{"paths":[]}`, `{"paths":["/ok","/"]}`, `{"paths":["/robots.txt"]}`, `{"paths":["ok"]}`, `{"paths":"/ok"}`} {
		f.call("PUT", path, `{"traps":`+body+`}`, 400)
	}
	check(stored(), "block", "/only-a-trap", "/old/")
	f.probe("/ok", 200)
	// Each field, and any unrelated edit, keeps the rest.
	check(f.call("PUT", path, `{"traps":{"mode":"observe"}}`, 200), "observe", "/only-a-trap", "/old/")
	f.probe("/only-a-trap", 200)
	check(f.call("PUT", path, `{"name":"renamed"}`, 200), "observe", "/only-a-trap", "/old/")
	check(f.call("PUT", path, `{"traps":{"mode":"block","paths":["/new"]},"smart_ban":true}`, 200), "block", "/new")
	f.probe("/old/x", 200)
	f.probe("/new", 403)
	f.probe("/ok", 200)
	f.probe("/new", 403)
	f.probe("/ok", 403)
	if b := f.s.pipeline.Smart.Rows()[0]; b.Reason != "Trap" || b.Until-b.Changed != 900000 {
		t.Fatal(b)
	}
}
