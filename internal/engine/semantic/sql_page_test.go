package semantic

import (
	"io"
	"testing"
)

func TestReportPageProof(t *testing.T) {
	const list = "SELECT depot, route FROM service WHERE zone = 3 ORDER BY route "
	const keys = "SELECT DISTINCT town, street FROM stops ORDER BY town, street "
	a := New()
	dual := site
	dual.Engines.Coraza = true
	for _, q := range []string{
		keys + "LIMIT 8",
		keys + "DESC OFFSET 0 ROWS FETCH NEXT 20 ROWS ONLY",
		"SELECT DISTINCT s.province, s.city, s.block FROM stops s ORDER BY s.province ASC, s.city DESC, s.block LIMIT 80",
		list + "FETCH FIRST 1 ROW ONLY",
		list + "OFFSET 1 ROW FETCH NEXT 10 ROWS ONLY",
	} {
		if !safeSQLDocument(q) {
			t.Errorf("no page proof for %q", q)
		}
		item := form("/entry", q)
		r := item.request()
		if v := a.Detect(dual, r, "", nil); v.Action != "" || !a.VerifyCorazaDocument(dual, r, "content", q) {
			t.Errorf("unexpected review %s for %q", v.RuleID, q)
		}
		if body, err := io.ReadAll(r.Body); err != nil || string(body) != item.body {
			t.Fatal("document not replayable", err)
		}
		r.Body.Close()
		for _, extra := range []sample{search(q), item.with("X-Note", "{{ 12 + 3 }}"), form("/entry?x=2", q)} {
			r := extra.request()
			if v := a.Detect(dual, r, "", nil); v.Action != "block" || a.VerifyCorazaDocument(dual, r, "content", q) {
				t.Errorf("page cleared other evidence %q", q)
			}
			if r.Body != nil {
				r.Body.Close()
			}
		}
	}
	for _, q := range []string{
		keys, keys + "LIMIT 0", keys + ", town LIMIT 1",
		"SELECT town, street FROM stops ORDER BY town, street LIMIT 5",
		"SELECT DISTINCT town, street FROM stops ORDER BY street, town LIMIT 5",
		"SELECT DISTINCT town, street FROM stops ORDER BY town LIMIT 5",
		"SELECT DISTINCT town FROM stops ORDER BY town LIMIT 5",
		"SELECT DISTINCT town, street, town FROM stops ORDER BY town, street, town LIMIT 5",
		"SELECT DISTINCT town AS town, street FROM stops ORDER BY town, street LIMIT 5",
		"SELECT DISTINCT town, street FROM stops ORDER BY town, s.street LIMIT 5",
		"SELECT DISTINCT town, street FROM stops ORDER BY 1, 2 LIMIT 5",
		"SELECT town, street FROM stops WHERE zone = 3 FETCH FIRST 5 ROWS ONLY",
		list + "OFFSET 3 ROWS", list + "OFFSET 3 FETCH NEXT 1 ROW ONLY",
		list + "FETCH NEXT 0 ROWS ONLY", list + "FETCH FIRST 1000000 ROWS ONLY",
		list + "FETCH FIRST 5 PERCENT ROWS ONLY", list + "FETCH NEXT 5 ROWS WITH TIES",
		list + "FETCH 1 ROW ONLY", list + "FETCH FIRST ROW ONLY",
		list + "FETCH FIRST 5 ROWS", list + "LIMIT 1 FETCH FIRST 5 ROWS ONLY",
		list + "OFFSET 2.5 ROWS FETCH NEXT 1 ROW ONLY",
	} {
		if safeSQLDocument(q) {
			t.Errorf("unproved page %q", q)
		}
	}
}
