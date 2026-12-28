package semantic

import (
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestReportSharedExpressions(t *testing.T) {
	for _, query := range []string{
		"SELECT team, COUNT(*) AS visits FROM matches GROUP BY team HAVING COUNT(*) >= 3 ORDER BY visits DESC LIMIT 12 OFFSET 4",
		"SELECT region, COUNT(day) AS total FROM schedules GROUP BY region HAVING total > 0 ORDER BY COUNT(day) DESC",
		"SELECT LOWER(team) AS league, SUM(points) AS earned FROM matches WHERE (season = 3 AND valid IS TRUE) GROUP BY LOWER(team) HAVING SUM(points) > 0 ORDER BY SUM(points) DESC",
		"SELECT TRIM(r.city) AS place, COUNT(DISTINCT r.station) AS n FROM routes r GROUP BY TRIM(city) HAVING n >= 2 ORDER BY TRIM(city)",
		"SELECT district, ROUND(AVG(age), 2) AS mean FROM trials GROUP BY district HAVING ROUND(AVG(age),2) >= 1.5 ORDER BY mean DESC",
		"SELECT sector, SUM(rate * units) AS gross, COUNT(1) AS volume FROM records GROUP BY sector HAVING gross > 12 AND volume >= 3 ORDER BY SUM(rate * units), sector",
		"SELECT line, (units * cost) AS price FROM orders WHERE (status IN (1,2) AND (day >= :lo AND day <= :hi)) ORDER BY units * cost DESC",
		"SELECT code, ROUND(rate * 1.25, 0) AS amount FROM fees ORDER BY amount LIMIT 25, 5",
		"SELECT DISTINCT item, LENGTH(label) AS size FROM names ORDER BY LENGTH(label), item LIMIT 5 OFFSET 0",
		"SELECT a.region, AVG(b.duration) AS mean FROM shifts a LEFT JOIN days b ON a.id=b.shift AND b.day=a.day GROUP BY a.region HAVING AVG(b.duration) > 5 ORDER BY mean",
		"SELECT [zone], SUM([volume]) AS [total] FROM [deliveries] GROUP BY [zone] ORDER BY [total]",
		"SELECT `s`.`code`, `s`.`price` FROM `sales` AS `s` WHERE `s`.`day` = 1 ORDER BY `s`.`price` LIMIT 8 OFFSET 2",
	} {
		if !safeSQLDocument(query) || !safeSQLEditorValue(query) {
			t.Errorf("unrecognized linked report: %q", query)
		}
		var s scan
		s.sql(query)
		r := form("/save", query).request()
		if got := New().Detect(site, r, "", nil); got.Action != "" {
			t.Errorf("unresolved report: %s: %+v", query, got)
		}
		r.Body.Close()
		if s.best.RuleID != "sem-sqli-select" {
			t.Errorf("ordinary SQL finding changed for %s: %+v", query, s.best)
		}
		for _, tail := range []string{" -- note", ";", " /* note */", " UNION SELECT page FROM books", ")", " AND 1=1", "\x00"} {
			if safeSQLDocument(query + tail) {
				t.Errorf("accepted prefix of %q", query+tail)
			}
		}
	}
}

func TestReportAggregateBoundaries(t *testing.T) {
	const grouped = "SELECT area, COUNT(*) AS n, SUM(value) AS amount FROM measures GROUP BY area "
	for _, tail := range []string{
		"HAVING", "HAVING n >=", "HAVING amount > n", "HAVING n > 0", "HAVING n >= 01", "HAVING n < 1",
		"HAVING COUNT(*) = 0", "HAVING COUNT(*) != 0", "HAVING n > -1", "HAVING n >= 2.0",
		"HAVING n > '3'", "HAVING n > :num", "HAVING area > 1", "HAVING 1=1", "HAVING n = n",
		"HAVING MAX(value) > 1", "HAVING SUM(DISTINCT value) > 1", "HAVING SUM(items) > 2",
		"HAVING SUM(other.value) > 1", "HAVING SUM(value + fee) > 5", "HAVING COUNT(1) > 1",
		"HAVING n > 2 AND", "HAVING n > 2 OR n < 3", "HAVING n > 2 AND 2 = 2",
		"HAVING n > 1 GROUP BY area", "ORDER BY n HAVING n > 1", "ORDER BY n + 1",
		"ORDER BY COUNT(DISTINCT area)", "ORDER BY COUNT(1)", "ORDER BY more", "ORDER BY 1",
		"ORDER BY SUM(value) DESC, other.value", "ORDER BY n, unknown", "ORDER BY MIN(value)",
	} {
		if safeSQLDocument(grouped + tail) {
			t.Errorf("unproved clause: %s", tail)
		}
	}
	for _, query := range []string{
		"SELECT district, COUNT(code) AS n FROM jobs GROUP BY district HAVING n >= 0",
		"SELECT district, COUNT(*) AS n FROM jobs WHERE n=1 GROUP BY district HAVING n > 4",
		"SELECT zone, AVG(value) AS value FROM jobs GROUP BY zone HAVING value >= 3",
		"SELECT zone, SUM(value) AS n FROM jobs GROUP BY zone, (n)",
		"SELECT zone, SUM(value) AS n FROM jobs GROUP BY LOWER(zone)",
		"SELECT LOWER(zone) AS label, COUNT(*) FROM jobs GROUP BY UPPER(zone)",
		"SELECT LOWER(zone) AS label, COUNT(*) FROM jobs GROUP BY LOWER(zone) ORDER BY zone",
		"SELECT zone, COUNT(*) FROM jobs GROUP BY zone, LOWER(extra)",
		"SELECT zone, SUM(a*b) AS amount FROM jobs GROUP BY zone ORDER BY SUM(a+b)",
		"SELECT zone, SUM(a*b) AS amount FROM jobs GROUP BY zone HAVING SUM(b*a) > 2",
		"SELECT zone, ROUND(AVG(hours),2) AS mean FROM jobs GROUP BY zone HAVING ROUND(AVG(hours),1) > 2",
		"SELECT zone, ROUND(AVG(hours),2) AS mean FROM jobs GROUP BY zone ORDER BY AVG(hours)",
		"SELECT code, ROUND(2,1) AS cost FROM jobs ORDER BY cost LIMIT 4",
		"SELECT code, ROUND(price,rate) AS cost FROM jobs ORDER BY cost LIMIT 4",
		"SELECT code, ROUND(price,10) AS cost FROM jobs ORDER BY cost LIMIT 4",
		"SELECT code, ROUND(ROUND(price,2),1) AS cost FROM jobs ORDER BY cost LIMIT 4",
		"SELECT code, price * 2 AS cost FROM jobs ORDER BY price * 3 LIMIT 4",
		"SELECT code, rate AS cost FROM jobs HAVING cost > 1 ORDER BY cost LIMIT 4",
		"SELECT code, rate AS cost FROM jobs WHERE cost=2 ORDER BY cost LIMIT 4",
		"SELECT code, secret FROM jobs WHERE zone=2 ORDER BY code LIMIT 4 OFFSET 8",
		"SELECT code, rate FROM jobs WHERE x=2 ORDER BY TRIM(code) LIMIT 4",
		"SELECT a.code, b.rate FROM jobs a JOIN fees b ON a.code=b.code AND b.zone=b.city",
		"SELECT a.code, b.rate FROM jobs a JOIN fees b ON a.code=b.code AND c.zone=a.zone",
		"SELECT a.code, b.rate FROM jobs a JOIN fees b ON a.code=b.code AND a.zone=1",
		"SELECT [a], [b] FROM jobs WHERE [a]=2 ORDER BY [b] LIMIT 4",
		"SELECT [a], [b] FROM [jobs] WHERE [a]=2 ORDER BY [B] LIMIT 4",
		"SELECT [a], [b] FROM `jobs` WHERE [a]=2 ORDER BY [b] LIMIT 4",
		"SELECT [a], [b] FROM [pg_catalog] WHERE [a]=2 ORDER BY [b] LIMIT 4",
	} {
		if safeSQLDocument(query) {
			t.Errorf("unbound expression: %q", query)
		}
	}
}

func TestReportFilterAndPageBounds(t *testing.T) {
	const head = "SELECT line, base FROM rates WHERE "
	const tail = " ORDER BY line LIMIT 2"
	nested := func(n int) string {
		return head + strings.Repeat("(", n) + "base >= ?" + strings.Repeat(")", n) + tail
	}
	if !safeSQLDocument(nested(sqlEditorMaxDepth)) || safeSQLDocument(nested(sqlEditorMaxDepth+1)) {
		t.Fatal("filter nesting budget")
	}
	for _, condition := range []string{"()", "(base=1", "base=?)", "(base=1 OR base=2)", "(base=1 AND)", "(price=price)", "(1=1)", "(x.base=1)", "(base=(SELECT 1))", "(base=?) AND (rate=:rate)"} {
		if safeSQLDocument(head + condition + tail) {
			t.Errorf("bad filter: %q", condition)
		}
	}
	for _, page := range []string{"", "-2", "0 OFFSET 1", "1 OFFSET", "1 OFFSET -1", "1 OFFSET 2.0", "1 OFFSET ?", "1 OFFSET 1000000", "0,0", "2,", ",2", "2,3 OFFSET 4", "1 OFFSET 1 OFFSET 1"} {
		if safeSQLDocument(head + "base=2 ORDER BY line LIMIT " + page) {
			t.Errorf("bad page: %q", page)
		}
	}
	if safeSQLDocument("SELECT line, COUNT(*) FROM rates GROUP BY line LIMIT 2 OFFSET 1") ||
		safeSQLDocument("SELECT line, base FROM rates ORDER BY line LIMIT 2 OFFSET 1") {
		t.Fatal("pagination replaced other required evidence")
	}
}

func TestReportClauseScope(t *testing.T) {
	const query = "SELECT team, COUNT(*) AS visits FROM matches WHERE (season=1) GROUP BY team HAVING COUNT(*) >= 3 ORDER BY visits DESC LIMIT 12 OFFSET 4"
	a := New()
	dual := site
	dual.Engines.Coraza = true
	body, err := json.Marshal(map[string]string{"article": query})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		req sample
		key string
	}{
		{jsonPost("/draft", string(body)), "json.article"},
		{form("/draft", query), "content"},
	} {
		r := tc.req.request()
		for range 2 {
			if got := a.Detect(dual, r, "", nil); got.Action != "" ||
				!a.VerifyCorazaDocument(dual, r, tc.key, query) || a.VerifyCorazaDocument(dual, r, "unrelated", query) {
				t.Errorf("incorrect review for %s: %+v", tc.key, got)
			}
		}
		raw, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil || string(raw) != tc.req.body {
			t.Fatal("body replay changed", err)
		}
	}
	observe := dual
	observe.Mode = "observe"
	if got := a.Detect(observe, form("/draft", query).request(), "", nil); got.RuleID != "sem-sqli-select" {
		t.Errorf("observation changed: %+v", got)
	}
	for _, req := range []sample{
		search(query),
		form("/draft", strings.Replace(query, "COUNT(*) >=", "COUNT(other) >=", 1)),
		form("/draft", query+" /* trailing */"),
		jsonPost("/draft", `{"article":"`+query+`","other":"SELECT value FROM rows"}`),
	} {
		if got := a.Detect(dual, req.request(), "", nil); got.Action != "block" {
			t.Errorf("unexplained document %s %s: %+v", req.path, req.body, got)
		}
	}
}
