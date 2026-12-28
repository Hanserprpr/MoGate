package semantic

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestReportInputBoundaries(t *testing.T) {
	if !safeSQLEditorValue("withdrawals a JOIN vouchers b ON a.form=b.id") {
		t.Fatal("WITH-prefix relation name is not a CTE")
	}
	for _, q := range []string{
		"SELECT LOCALTIME, COUNT(*) AS n FROM readings GROUP BY LOCALTIME HAVING COUNT(*) > 2",
		"SELECT LOCALTIMESTAMP, COUNT(*) AS n FROM readings GROUP BY LOCALTIMESTAMP HAVING n >= 3",
		"SELECT room, COUNT(*) AS n FROM rooms GROUP BY room HAVING n > 5 AND COUNT(*) < 3",
		"SELECT room, COUNT(*) AS n, COUNT(1) AS m FROM rooms GROUP BY room HAVING m < 3 AND n > 5",
		"SELECT shop, COUNT(DISTINCT shop) AS n FROM receipts GROUP BY shop HAVING n > 1",
		"SELECT shop, COUNT(DISTINCT shop) AS n FROM receipts GROUP BY shop HAVING n <= 01",
		"SELECT shop, COUNT(DISTINCT shop) AS n FROM receipts GROUP BY shop HAVING n = 9",
		"SELECT shop, COUNT(DISTINCT shop) AS n FROM receipts GROUP BY shop HAVING n >= 0",
	} {
		if VerifyAggregateReport(q) || safeSQLDocument(q) {
			t.Errorf("unproved report %q", q)
		}
	}
	for _, q := range []string{
		"SELECT shop, COUNT(DISTINCT shop) AS n FROM receipts GROUP BY shop HAVING n = 1",
		"SELECT shop, COUNT(DISTINCT district) AS n FROM receipts GROUP BY shop HAVING n > 1",
	} {
		if !VerifyAggregateReport(q) {
			t.Errorf("lost report %q", q)
		}
	}
}

func TestReportStringFilterAndPagination(t *testing.T) {
	for _, q := range []string{
		"SELECT group_id, station FROM surveys WHERE (season='autumn') ORDER BY station LIMIT 15",
		"SELECT shop, COUNT(*) AS n FROM visits WHERE status='new' GROUP BY shop HAVING n >= 3 ORDER BY n LIMIT 30",
		"SELECT item, SUM(units) AS n FROM purchases WHERE channel='desk' AND region='S' GROUP BY item ORDER BY n DESC LIMIT 20",
	} {
		a := New()
		raw, _ := json.Marshal(map[string]string{"value": q})
		for _, item := range []sample{form("/draft", q), jsonPost("/draft", string(raw)), post("/draft", "application/xml", "<note>"+q+"</note>")} {
			req := item.request()
			v := a.Detect(site, req, "", nil)
			req.Body.Close()
			if v.Action != "" {
				t.Errorf("wanted a report %s: %s %q", item.contentType, v.RuleID, q)
			}
		}
		for _, item := range []sample{search(q), form("/draft", q+" LIMIT 8"), form("/draft", q+" -- note"), form("/draft", strings.Replace(q, "='", "=''", 1)), jsonPost("/draft", `{"value":"`+q+`","aside":"{{ 31 + 6 }}"}`)} {
			if v := a.Detect(site, item.request(), "", nil); v.Action != "block" {
				t.Errorf("unexpected report: %s %s", item.path, item.contentType)
			}
		}
	}
}
