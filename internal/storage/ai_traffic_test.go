package storage

import (
	"errors"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestAITrafficFleet(t *testing.T) {
	now := time.Now()
	hub := openStore(t, t.TempDir())
	edge := openStore(t, t.TempDir())
	registerTrafficNode(t, hub, "edge", now)
	check(t, hub.SaveSite(model.Site{ID: "test", Name: "forum", NodeID: "edge"}))
	check(t, edge.SaveSite(model.Site{ID: "test", Name: "forum"}))
	_, err := hub.UpdateFleetNodeHeartbeat("edge", "", model.FleetHeartbeatRequest{AppliedRevision: 1}, now)
	check(t, err)
	edge.Record("test", false, time.Millisecond)
	for range 2 {
		edge.RecordTiming("test", false, model.RequestTiming{Total: time.Millisecond, Status: 304, AI: model.AISample{Channel: "Meta-WebIndexer", Verified: true}})
		check(t, edge.Flush())
	}
	page, err := edge.LocalTrafficPage(t.Context(), minuteOf(now)-60, minuteOf(time.Now())+60, "", 100)
	check(t, err)
	report := model.FleetTrafficReport{Revision: 1, Complete: true, Buckets: page}
	for range 2 {
		check(t, hub.SaveFleetTraffic("edge", report, time.Now()))
	}
	got, err := hub.AITraffic(t.Context(), time.Hour, "test", "Meta")
	check(t, err)
	if len(got.Items) != 1 || got.Items[0].Verified != 2 || got.Items[0].Success != 2 || got.Items[0].Kind != "search" {
		t.Fatal(got.Items)
	}
	for _, site := range got.Sites {
		if site.ID == "test" && (site.Requests != 3 || site.Observed != 2 || site.Missing || site.First == nil) {
			t.Fatal(site)
		}
	}
	x := report.Buckets[0].Timing
	for _, invalid := range []map[string]model.AICounts{
		{"bad": {Requests: 1}}, {"GPTBot": {Requests: 1, Blocked: 1}}, {"GPTBot": {Requests: 1, Verified: 2}},
		{"ref:Meta": {Requests: 1, Success: 1}}, {"ref:Meta": {Requests: 1, Tagged: 2}}, {"GPTBot": {Requests: 1, Tagged: 1}},
		{"Meta-WebIndexer": {Requests: 2}, "GPTBot": {Requests: 1}},
	} {
		x.AI = invalid
		if err := hub.SaveFleetTraffic("edge", report, time.Now()); !errors.Is(err, ErrInvalidFleetTraffic) {
			t.Fatal(err, invalid)
		}
	}
}
