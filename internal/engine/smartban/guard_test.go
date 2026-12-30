package smartban

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"mogate/internal/model"
)

var strong = model.Verdict{Engine: "semantic", AttackType: "SQLi", Action: "block", StatusCode: 403}

const ip = "192.0.2.11"

func clocked() (*Guard, *int64) {
	g := New()
	now := time.Now().UnixMilli()
	g.now = func() time.Time { return time.UnixMilli(now) }
	return g, &now
}
func issue(g *Guard, addr string) {
	for range 5 {
		g.Record("s", addr, strong)
	}
}
func TestLadder(t *testing.T) {
	g, now := clocked()
	for i, d := range []int64{15 * minute, 120 * minute, day, 15 * minute, 7 * day, 15 * minute, 120 * minute, day, 15 * minute, 30 * day} {
		issue(g, ip)
		b := g.Rows()[0]
		if b.Until != *now+d || len(b.History) != i+1 {
			t.Fatalf("round %d got %+v want %d", i+1, b, d)
		}
		if g.Check("s", ip).StatusCode != 403 || g.Check("other", ip).Action != "" {
			t.Fatal("scope")
		}
		issue(g, ip)
		*now = b.Until
		if g.Check("s", ip).Action != "" {
			t.Fatal("expired")
		}
	}
	if len(g.Rows()) != 0 {
		t.Fatal("history retained after 30d")
	}
	issue(g, ip)
	if g.Rows()[0].Until != *now+15*minute {
		t.Fatal("did not reset")
	}
}

func TestConfidenceAndWindow(t *testing.T) {
	g, now := clocked()
	for range 12 {
		for _, v := range []model.Verdict{{Engine: "vibeguard", Action: "block", AttackType: "AIBot"}, {Engine: "cc", Action: "block"}, {Engine: "semantic", Action: "observe", AttackType: "SQLi"}, {Engine: "coraza", Action: "block", AttackType: "RCE", StatusCode: 503}, {Engine: "coraza", Action: "block", AttackType: "VirtualPatch", StatusCode: 403}, {Engine: "coraza", Action: "observe", AttackType: "Exposure", StatusCode: 403}, {}} {
			g.Record("s", ip, v)
		}
	}
	g.Record("s", ip, strong)
	*now += 5 * minute
	medium := model.Verdict{Engine: "vibeguard", Action: "block", AttackType: "Exposure"}
	for range 9 {
		g.Record("s", ip, medium)
	}
	if len(g.Rows()) > 0 {
		t.Fatal("low confidence or stale request counted")
	}
	g.Record("s", ip, medium)
	if len(g.Rows()) != 1 {
		t.Fatal("no ban")
	}
}

func TestSensitiveFilePatchCounts(t *testing.T) {
	g, _ := clocked()
	probe := model.Verdict{Engine: "coraza", Action: "block", AttackType: "Exposure", StatusCode: 403}
	for range 9 {
		g.Record("s", ip, probe)
	}
	if len(g.Rows()) > 0 {
		t.Fatal("banned below the threshold")
	}
	g.Record("s", ip, probe)
	if rows := g.Rows(); len(rows) != 1 || rows[0].Reason != "Exposure" {
		t.Fatal(rows)
	}
}

func TestNetworkReview(t *testing.T) {
	for _, format := range []string{"192.0.2.%d", "2001:db8:1:1::%d"} {
		g, now := clocked()
		for i := range 20 {
			issue(g, fmt.Sprintf(format, i+1))
			if i == 3 && len(g.Networks()) > 0 {
				t.Fatal("too early")
			}
			if i == 4 && g.Networks()[0].Review {
				t.Fatal("too early to review")
			}
		}
		if n := g.Networks()[0]; !n.Review || n.Addresses != 20 || n.Malicious != 100 {
			t.Fatal(n)
		}
		a := fmt.Sprintf(format, 50)
		for range 20 {
			if g.Check("s", a).Action != "" {
				t.Fatal("clean visitor blocked")
			}
		}
		g.Record("s", a, strong)
		for range 10 {
			if g.Check("s", a).Action != "" {
				t.Fatal("premature limit")
			}
		}
		if g.Check("s", a).StatusCode != 429 {
			t.Fatal("expected limit")
		}
		for range 15 {
			g.Record("s", fmt.Sprintf(format, 80), model.Verdict{})
		}
		if g.Networks()[0].Review {
			t.Fatal("insufficient ratio")
		}
		*now += 10 * minute
		if len(g.Networks()) != 0 || g.Check("s", a).Action != "" {
			t.Fatal("network expiry")
		}
	}
}

func TestConcurrentAndSync(t *testing.T) {
	g, _ := clocked()
	var wg sync.WaitGroup
	for range 64 {
		wg.Go(func() { issue(g, ip) })
	}
	wg.Wait()
	b := g.Rows()[0]
	if len(b.History) != 1 {
		t.Fatal(b)
	}
	hub := New()
	allowed := map[string]bool{"s": true}
	b.Until = 1 << 60
	b.History = []int64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	if err := hub.Merge([]model.SmartBan{b}, map[string]bool{}); err != nil || len(hub.Rows()) > 0 {
		t.Fatal("scope")
	}
	if err := hub.Merge([]model.SmartBan{b, b}, allowed); err != nil {
		t.Fatal(err)
	}
	if rec := hub.Rows()[0]; rec.Until != rec.Changed+15*minute || len(rec.History) != 1 {
		t.Fatal(rec)
	}
	if _, err := hub.Release("s", ip, b.Changed-1); err != ErrStale {
		t.Fatal(err)
	}
	if _, err := hub.Release("s", ip, b.Changed); err != nil {
		t.Fatal(err)
	}
	if err := hub.Merge([]model.SmartBan{b}, allowed); err != nil {
		t.Fatal(err)
	}
	if err := g.Merge(hub.Page("", allowed).Items, nil); err != nil || g.Check("s", ip).Action != "" {
		t.Fatal("stale report restored release", err)
	}
}

func TestRecurring(t *testing.T) {
	var rows []model.SmartBan
	for i := range 5 {
		rows = append(rows, model.SmartBan{IP: fmt.Sprintf("192.0.2.%d", i), SiteID: "s", History: []int64{day, day + minute, 2 * day}})
	}
	if len(Recurring(rows[:4])) != 0 {
		t.Fatal("duplicate hits counted as unique")
	}
	if got := Recurring(rows); len(got) != 1 || got[0].Days != 2 || got[0].Prefix != "192.0.2.0/24" {
		t.Fatal(got)
	}
}

func TestSmartPageRotation(t *testing.T) {
	g, now := clocked()
	for i := range pageSize + 1 {
		issue(g, fmt.Sprintf("2001:db8::%x", i+1))
	}
	first := g.Page("", nil)
	last := g.Page(first.Cursor, nil)
	if len(first.Items) != pageSize || first.Cursor == "" || last.Cursor != "" || len(last.Items) != 1 || index(last.Items[0]) <= first.Cursor {
		t.Fatal("page rotation lost rows")
	}
	*now += 30 * day
	if len(g.Page("", nil).Items) > 0 {
		t.Fatal("stale history")
	}
}
