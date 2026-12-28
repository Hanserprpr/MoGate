package semantic

import (
	"strings"
	"testing"
)

func TestSQLDocumentRequiresIndependentContext(t *testing.T) {
	for _, v := range []string{
		"  select station, platform from departures\nwhere active is true order by station asc, platform desc limit 30 ",
		"SELECT DISTINCT b.branch, b.opened FROM branches AS b WHERE b.opened IS NOT NULL ORDER BY b.branch LIMIT 40",
		"SELECT surname AS label, given_name FROM pupils WHERE grade IN (4,5) ORDER BY label LIMIT 10",
		"SELECT floor, COUNT(*) AS visits FROM readings GROUP BY floor",
		"SELECT MAX(speed) AS peak, day FROM readings WHERE speed BETWEEN 10 AND 28 GROUP BY day",
		"SELECT aisle, floor, AVG(price), SUM(units) AS sold FROM receipts WHERE status IN ('ok','new') GROUP BY aisle, floor ORDER BY sold DESC",
		"SELECT a.title, b.room FROM acts AS a JOIN bookings AS b ON b.act_id = a.id",
		"SELECT a.title, b.room FROM acts a INNER JOIN bookings b ON a.id=b.act_id WHERE b.room = 'A'",
		"SELECT Acts.title, B.room FROM acts LEFT OUTER JOIN bookings b ON acts.id=B.act_id ORDER BY b.room",
		"SELECT a.label, SUM(b.units) AS units FROM branches a LEFT JOIN invoices b ON a.id=b.branch_id GROUP BY a.label",
	} {
		if !safeSQLDocument(v) || !safeSQLEditorValue(v) {
			t.Errorf("expected a complete document query: %q", v)
		}
		var s scan
		s.sql(v)
		if s.best.RuleID == "" {
			t.Errorf("ordinary SQL detection lost its signal: %q", v)
		}
	}
}

func TestSQLDocumentNarrowerThanEditor(t *testing.T) {
	for _, v := range []string{
		"SELECT category",
		"SELECT label FROM shelves",
		"SELECT label, code FROM shelves",
		"SELECT label, code FROM shelves WHERE level = 3",
		"SELECT label, code FROM shelves ORDER BY code LIMIT 8",
		"SELECT label, code FROM shelves WHERE level = 3 ORDER BY code",
		"SELECT label, code FROM shelves WHERE level = 3 ORDER BY code LIMIT 0",
		"SELECT label, code FROM shelves WHERE title = 'O''Neil' ORDER BY code LIMIT 20",
		"SELECT label FROM shelves WHERE level = 3 ORDER BY label LIMIT 8",
		"SELECT label AS a, shelves.label AS b FROM shelves WHERE level = 3 ORDER BY label LIMIT 8",
		"SELECT code, code AS label FROM shelves WHERE level = 3 ORDER BY code LIMIT 8",
		"SELECT label, code FROM shelves GROUP BY label, code",
		"SELECT label, SUM(qty) FROM shelves GROUP BY code",
		"SELECT label, SUM(qty) FROM shelves WHERE qty > 1 ORDER BY label LIMIT 8",
		"SELECT COUNT(*), SUM(qty) FROM shelves GROUP BY code",
		"SELECT label, LOWER(code) FROM shelves GROUP BY label",
		"SELECT label, COUNT(*) FROM shelves GROUP BY x.label",
		"SELECT label, code FROM shelves WHERE x.level = 3 ORDER BY label LIMIT 8",
		"SELECT label, code FROM shelves WHERE level = 3 ORDER BY x.label LIMIT 8",
		"SELECT label, code FROM private.shelves WHERE level = 3 ORDER BY label LIMIT 8",
		"SELECT [label], code FROM shelves WHERE level = 3 ORDER BY label LIMIT 8",
		"SELECT item, 'heading' AS label FROM samples WHERE qty > 0 ORDER BY item LIMIT 10",
		"SELECT * FROM supplies",
		"SELECT DISTINCT * FROM supplies",
		"SELECT COUNT(*) AS total FROM events",
		"SELECT 2 AS label FROM samples",
		"SELECT item, 'heading' AS label FROM samples",
		"SELECT item, NULL FROM samples",
		"SELECT item, FALSE FROM samples",
		"SELECT item, price + 7 FROM samples",
		"SELECT [label] FROM shelves",
		"SELECT shelf FROM archive.racks",
		"SELECT d.shelf FROM (SELECT shelf FROM racks) AS d",
		"SELECT CASE color WHEN 'blue' THEN 8 ELSE 9 END FROM paints",
		"CASE WHEN width > 12 THEN 3 ELSE 2 END",
		"lanes a JOIN limits b ON a.id = b.lane_id",
		"(SELECT line FROM sketches) AS view_rows",
		"SELECT b.width FROM boards AS a",
		"SELECT boards.width FROM boards AS a",
		"SELECT width FROM boards WHERE b.kind = 'oak'",
		"SELECT width FROM boards GROUP BY b.width",
		"SELECT width FROM boards ORDER BY b.width",
		"SELECT name FROM artists a JOIN venues b ON a.id = b.artist_id",
		"SELECT a.name FROM artists a JOIN venues b ON a.id = b.artist_id",
		"SELECT a.name, a.city FROM artists a JOIN venues b ON a.id = b.artist_id",
		"SELECT a.name, c.title FROM artists a JOIN venues b ON a.id = b.artist_id",
		"SELECT a.name, b.title FROM artists a JOIN venues b ON a.id = c.artist_id",
		"SELECT a.name, b.title FROM artists a JOIN venues b ON a.id > b.artist_id",
		"SELECT a.name, b.title FROM artists a JOIN venues b ON a.id = b.artist_id WHERE rank = 1",
		"SELECT a.name FROM artists a JOIN venues b ON a.id = c.artist_id",
		"SELECT a.name FROM artists a JOIN venues a ON a.id = b.artist_id",
		"SELECT a.name FROM artists a JOIN venues b ON a.id > b.artist_id",
		"SELECT a.name FROM artists a JOIN venues b ON b.rank = 7",
		"SELECT a.name FROM artists a JOIN venues b ON a.id = b.artist_id AND a.rank = 1",
		"SELECT a.name FROM artists a JOIN venues b USING (id)",
		"SELECT a.name FROM artists a CROSS JOIN venues b",
		"SELECT a.name FROM artists a JOIN venues b ON a.id = b.artist_id WHERE rank = 1",
		"SELECT a.name FROM artists a JOIN venues b ON a.id = b.artist_id JOIN blocks c ON b.id = c.venue_id",
	} {
		if !safeSQLEditorValue(v) {
			t.Errorf("regression in the explicit editor grammar: %q", v)
		}
		if safeSQLDocument(v) {
			t.Errorf("insufficient document evidence: %q", v)
		}
	}
}

func TestSQLDocumentBudgets(t *testing.T) {
	const query = "SELECT dept, SUM(units) FROM sales GROUP BY dept"
	maxBytes := query + strings.Repeat(" ", sqlEditorMaxBytes-len(query))
	// Fill the token budget with columns, using DISTINCT for an odd gap.
	const list = "SELECT a, b FROM items WHERE qty > 0 ORDER BY a LIMIT 1"
	var buf [sqlEditorMaxTokens]token
	padding := sqlEditorMaxTokens - len(sqlEditorTokens(list, &buf))
	maxTokens := "SELECT " + strings.Repeat("c,", padding/2) + list[len("SELECT "):]
	if padding%2 != 0 {
		maxTokens = "SELECT DISTINCT " + maxTokens[len("SELECT "):]
	}
	overTokens := strings.Replace(maxTokens, "FROM items", "FROM items t", 1)
	if !safeSQLDocument(maxBytes) || safeSQLDocument(maxBytes+" ") ||
		!safeSQLDocument(maxTokens) || safeSQLDocument(overTokens) {
		t.Fatal("unexpected document byte or token limit")
	}
}

func TestSQLDocumentRejectsIncompleteOrAmbiguousInput(t *testing.T) {
	for _, v := range []string{
		"", " ", "SELECT", "SELECT FROM sketches", "SELECT page, FROM sketches",
		"SELECT page FROM", "SELECT page FROM sketches AS", "SELECT page FROM sketches WHERE",
		"SELECT page FROM sketches ORDER BY DESC", "SELECT SUM(page FROM sketches",
		"SELECT page FROM sketches WHERE label = 'unfinished",
		"SELECT page FROM sketches WHERE 2 = 2", "SELECT page FROM sketches WHERE page = page",
		"SELECT page FROM sketches WHERE page = 1 OR page = 2",
		"SELECT page FROM sketches; SELECT title FROM index_cards",
		"SELECT page FROM sketches UNION SELECT title FROM index_cards",
		"SELECT page FROM sketches /* note */", "SELECT custom_fn(page) FROM sketches",
		"SELECT page FROM information_schema.tables", "SELECT page FROM sqlite_master",
		"SELECT page FROM sketches\x00", "SELECT page FROM sketches\u200b",
		"SELECT page FROM sketches WHERE label = '%32'",
		"SELECT page FROM sketches " + strings.Repeat(" ", sqlEditorMaxBytes),
		"SELECT " + strings.Repeat("a,", sqlEditorMaxTokens/2) + "b FROM drawings",
	} {
		if safeSQLDocument(v) {
			t.Errorf("unexpected document evidence: %q", v)
		}
	}
}

func BenchmarkSQLDocument(b *testing.B) {
	for _, tc := range []struct{ name, input string }{
		{"text", "Notes from the last workshop"},
		{"columns", "SELECT customer, units FROM receipts WHERE units > 8 ORDER BY units DESC LIMIT 12"},
		{"grouping", "SELECT category, COUNT(*) AS rows FROM filings GROUP BY category"},
		{"join", "SELECT a.title, b.room FROM acts a JOIN bookings b ON a.id = b.act_id"},
		{"tokenLimit", "SELECT " + strings.Repeat("a,", sqlEditorMaxTokens/2) + "b FROM drawings"},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				safeSQLDocument(tc.input)
			}
		})
	}
}
