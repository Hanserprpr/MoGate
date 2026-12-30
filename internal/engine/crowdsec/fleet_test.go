package crowdsec

import (
	"testing"
	"time"

	"mogate/internal/model"
)

func TestFleetExpiryAndAtomicReplacement(t *testing.T) {
	b := Bouncer{Cache: &Cache{}}
	now := time.Now().UTC()
	state := model.FleetCrowdSec{Status: "running", Version: "v1", LastSync: now, Count: 2}
	const ip = "192.0.2.8"
	row := model.Decision{ID: "test", Type: "ban", Value: ip, Duration: "1h", CreatedAt: now.Add(-30 * time.Minute)}
	expired := model.Decision{ID: "expired", Type: "captcha", Value: "192.0.2.9", Duration: "10m", CreatedAt: row.CreatedAt}
	if err := b.ApplyFleet(state, []model.Decision{row, expired}); err != nil {
		t.Fatal(err)
	}
	if got := b.Cache.Decisions(); len(got) != 1 || got[0] != row {
		t.Fatal(got)
	}
	if b.Detect(model.Site{}, nil, ip, nil).Action != "" || b.Detect(protected, nil, ip, nil).Action != "block" {
		t.Fatal("site gate")
	}
	if b.ApplyFleet(state, []model.Decision{}) == nil || len(b.Cache.Decisions()) != 1 {
		t.Fatal("accepted a truncated list")
	}
	state.Count = 1
	for _, bad := range []model.Decision{
		{ID: "oops", Type: "captcha", Value: "invalid", CreatedAt: now},
		{ID: "oops", Type: "ban", Value: ip},
		{ID: "oops", Type: "ban", Value: ip, CreatedAt: now, Duration: "bad"},
		{ID: "oops", Type: "unknown", Value: ip, CreatedAt: now},
	} {
		if b.ApplyFleet(state, []model.Decision{bad}) == nil || b.Status().Status != "degraded" || !b.Status().LastSync.Equal(now) || b.Detect(protected, nil, ip, nil).Action != "block" {
			t.Fatal("invalid set replaced known data", bad)
		}
	}
	if err := b.ApplyFleet(model.FleetCrowdSec{Status: "degraded"}, nil); err != nil || !b.Status().LastSync.Equal(now) || len(b.Cache.Decisions()) != 1 {
		t.Fatal("hub restart lost decisions")
	}
	if err := b.ApplyFleet(model.FleetCrowdSec{Status: "disabled"}, nil); err != nil || b.Status().Status != "disabled" || len(b.Cache.Decisions()) != 0 {
		t.Fatal("disable left decisions")
	}
}
