package semantic

import (
	"strings"
	"testing"
)

func TestSQLDocumentLabelClassification(t *testing.T) {
	for _, query := range []string{
		"SELECT code, CASE stage WHEN 1 THEN 'Started' ELSE 'Pending' END AS caption FROM jobs WHERE batch=3 ORDER BY code LIMIT 8",
		"select distinct case f.kind when 'r' then 'Rail' when 'b' then 'Bus' else 'On foot' end as mode, f.route from trips f order by mode, route limit 9",
		"SELECT line, CASE ready WHEN TRUE THEN 'Active' WHEN FALSE THEN 'Paused' ELSE 'Unknown' END AS state FROM queues WHERE day=? ORDER BY state",
		"SELECT CASE r.delta WHEN -1.5 THEN 'Below' WHEN 1.5 THEN 'Above' ELSE 'Other' END AS band, COUNT(*) FROM rates r WHERE r.day=:day GROUP BY r.delta",
		"SELECT p.title, CASE v.zone WHEN '01' THEN 'Front-row' ELSE 'Seated' END AS section FROM plays p LEFT JOIN venues v ON p.hall=v.id",
		"SELECT code, CASE kind WHEN 0 THEN 'Base' ELSE 'Extra' END AS tier, rate * units AS amount FROM fees ORDER BY amount LIMIT 4",
	} {
		valid, label := checkedSQLDocument(query)
		if !valid || !label || !safeSQLDocument(query) || !safeSQLEditorValue(query) {
			t.Errorf("expected a label report: %s", query)
		}
		var s scan
		s.sql(query)
		if s.best.RuleID == "" {
			t.Errorf("lost ordinary detector evidence: %s", query)
		}
		for _, suffix := range []string{" /* note */", " ;", " UNION SELECT x FROM t", "\x00", "\u200b"} {
			if valid, label := checkedSQLDocument(query + suffix); valid || label {
				t.Errorf("accepted a prefix: %q", query+suffix)
			}
		}
	}
	for _, query := range []string{
		"SELECT item, code FROM bins WHERE kind='CASE' ORDER BY item LIMIT 5",
		"SELECT item, ABS(delta) AS caption FROM bins ORDER BY caption LIMIT 4",
	} {
		if valid, label := checkedSQLDocument(query); !valid || label {
			t.Errorf("ordinary report classified as a label: %s", query)
		}
	}
}

func TestSQLDocumentLabelBranches(t *testing.T) {
	const prefix = "SELECT item, CASE "
	const suffix = " END AS caption FROM bins WHERE age>0 ORDER BY item LIMIT 5"
	for _, body := range []string{
		"WHEN code=1 THEN 'Open' ELSE 'Closed'",
		"1 WHEN 1 THEN 'Open' ELSE 'Closed'",
		"code WHEN NULL THEN 'Open' ELSE 'Closed'",
		"code WHEN other THEN 'Open' ELSE 'Closed'",
		"code WHEN ? THEN 'Open' ELSE 'Closed'",
		"code WHEN :arg THEN 'Open' ELSE 'Closed'",
		"code WHEN 'A' THEN 'Open' WHEN 2 THEN 'Pending' ELSE 'Closed'",
		"code WHEN 'A' THEN 'Open' WHEN 'a' THEN 'Pending' ELSE 'Closed'",
		"code WHEN 1 THEN 'Open' WHEN 01.00 THEN 'Pending' ELSE 'Closed'",
		"code WHEN -0.0 THEN 'Open' WHEN 0 THEN 'Pending' ELSE 'Closed'",
		"code WHEN 1 THEN 'Open' WHEN 2 THEN 'OPEN' ELSE 'Closed'",
		"code WHEN 1 THEN 'Open' WHEN 2 THEN 'Pending' ELSE 'open'",
		"code WHEN 1 THEN 'Open'",
		"code WHEN 1 THEN 8 ELSE 9",
		"code WHEN 1 THEN '1' ELSE 'Closed'",
		"code WHEN 1 THEN 'Open' ELSE 0",
		"code WHEN 1 THEN 'Open' ELSE ''",
		"code WHEN 1 THEN 'Open ' ELSE 'Closed'",
		"code WHEN 1 THEN 'O''Neil' ELSE 'Closed'",
		"code WHEN 1 THEN name ELSE 'Closed'",
		"code WHEN 1 THEN 'Open' ELSE name + 1",
		"code WHEN 1 THEN LOWER(name) ELSE 'Closed'",
		"code WHEN 1 THEN custom_fn(name) ELSE 'Closed'",
		"code WHEN 1 THEN CASE day WHEN 2 THEN 'Open' ELSE 'Later' END ELSE 'Closed'",
	} {
		query := prefix + body + suffix
		if valid, label := checkedSQLDocument(query); valid || label {
			t.Errorf("unexpected branch evidence: %s", query)
		}
	}
}

func TestSQLDocumentLabelBindings(t *testing.T) {
	const expr = "CASE code WHEN 1 THEN 'Open' ELSE 'Closed' END"
	const label = expr + " AS caption"
	const tail = " FROM bins WHERE age>0 ORDER BY item LIMIT 5"
	for _, query := range []string{
		expr, "SELECT " + label, "SELECT " + label + tail,
		"SELECT item, " + expr + tail,
		"SELECT item, " + expr + " + 1 AS caption" + tail,
		"SELECT item, " + label + ", " + expr + " AS other" + tail,
		"SELECT item, " + label + ", age AS Caption" + tail,
		"SELECT item, " + label + ", Caption" + tail,
		"SELECT code, " + label + tail,
		"SELECT item, " + label + " FROM bins",
		"SELECT item, " + label + " FROM bins ORDER BY caption",
		"SELECT item, " + label + " FROM bins ORDER BY item LIMIT 8",
		"SELECT item, " + label + " FROM bins ORDER BY bins.caption LIMIT 8",
		"SELECT item, " + label + " FROM bins WHERE caption=2 ORDER BY caption",
		"SELECT item, " + label + " FROM bins WHERE day=? ORDER BY caption LIMIT 0",
		"SELECT item, " + label + " FROM bins WHERE day=:arg ORDER BY extra",
		"SELECT " + label + ", COUNT(*) FROM bins GROUP BY item",
		"SELECT a.item, " + label + " FROM bins a JOIN boxes b ON a.id=b.id",
		"SELECT a.item, CASE x.code WHEN 1 THEN 'Open' ELSE 'Closed' END AS caption FROM bins a JOIN boxes b ON a.id=b.id",
		"SELECT a.item, CASE a.code WHEN 1 THEN 'Open' ELSE 'Closed' END AS caption FROM bins a JOIN boxes b ON a.id=b.id",
	} {
		if valid, label := checkedSQLDocument(query); valid || label {
			t.Errorf("accepted an unbound or incomplete report: %s", query)
		}
	}
}

func TestSQLDocumentLabelBounds(t *testing.T) {
	const prefix = "SELECT line, CASE code WHEN '"
	const suffix = " ELSE 'Other' END AS caption FROM trips ORDER BY caption LIMIT 3"
	const branches = " WHEN 'B' THEN 'Two' WHEN 'C' THEN 'Three' WHEN 'D' THEN 'Four'"
	maxText := strings.Repeat("a", sqlLabelMaxBytes)
	full := prefix + maxText + "' THEN '" + maxText + "'" + branches
	if !safeSQLDocument(full+suffix) ||
		safeSQLDocument(full+" WHEN 'E' THEN 'Five'"+suffix) ||
		safeSQLDocument(prefix+maxText+"x' THEN 'One'"+suffix) ||
		safeSQLDocument(prefix+"A' THEN '"+maxText+"x'"+suffix) {
		t.Fatal("unexpected label text or branch budget")
	}
}
