package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestLocalTrafficPage(t *testing.T) {
	s := openStore(t, t.TempDir())
	now := minuteOf(time.Now())
	for _, site := range []model.Site{{ID: "broadcast", NodeID: "*"}, {ID: "a", NodeID: "local"}, {ID: "remote", NodeID: "other"}} {
		check(t, s.SaveSite(site))
	}
	for _, id := range []string{"a", "broadcast", "remote", "gone", "site-1"} {
		for _, minute := range []int64{now - 120, now - 60, now, now + 60} {
			_, err := s.db.Exec("INSERT INTO metric_buckets VALUES (?,?,?,?,?)", minute, id, 10, 2, 12345)
			check(t, err)
		}
	}
	before, site := now+60, ""
	for page, id := range []string{"site-1", "broadcast", "a", "site-1", "broadcast", "a", ""} {
		rows, err := s.LocalTrafficPage(t.Context(), now-60, before, site, 1)
		check(t, err)
		if id == "" {
			if rows == nil || len(rows) != 0 {
				t.Fatal("end of range", rows)
			}
			break
		}
		want := model.FleetTrafficBucket{Minute: now - int64(page/3)*60, SiteID: id, Requests: 10, Blocked: 2, LatencyNS: 12345}
		if len(rows) != 1 || rows[0] != want {
			t.Fatalf("page %d: got %+v, want %+v", page, rows, want)
		}
		before, site = rows[0].Minute, rows[0].SiteID
	}
	check(t, s.DeleteSite("site-1"))
	rows, err := s.LocalTrafficPage(t.Context(), now, now+60, "", 513)
	check(t, err)
	if len(rows) != 2 {
		t.Fatal("deleted site still exported", rows)
	}
	if _, err := s.LocalTrafficPage(t.Context(), now, now+60, "", 514); err == nil {
		t.Fatal("unbounded result")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.LocalTrafficPage(ctx, now, now+60, "", 513); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
