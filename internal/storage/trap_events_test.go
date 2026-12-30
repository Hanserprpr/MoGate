package storage

import (
	"testing"
	"time"

	"mogate/internal/model"
)

func TestTrapEventsStayDistinct(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetAggregateWindow(10)
	now := time.Now().UTC()
	send := func(entry, kind string) (string, int) {
		e := model.AttackEvent{Timestamp: now, SiteID: "s", ClientIP: "192.0.2.1", Engine: "trap", RuleID: "trap-path", Action: "observed", AttackType: kind, MatchedPayload: entry}
		if !s.EnqueueLive(&e) {
			t.Fatal("rejected")
		}
		return e.ID, e.RepeatCount
	}
	first, _ := send("/pma/", "Trap")
	if id, n := send("/pma/", "Trap"); id != first || n != 2 {
		t.Fatal("same entry not aggregated", id, n)
	}
	if id, n := send("/pma/", "TrapLink"); id == first || n != 1 {
		t.Fatal("scored and unscored hits merged")
	}
	if id, n := send("/.git/", "Trap"); id == first || n != 1 {
		t.Fatal("different entries merged")
	}
}
