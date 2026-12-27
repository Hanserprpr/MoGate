package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestDigestAndSchedule(t *testing.T) {
	f := setup(t)
	f.call("POST", "/system/settings/test-digest", "", 400)
	var calls atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg struct{ Message string }
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
			t.Error(err)
		}
		for _, value := range []string{"168 小时", "192.0.2.4", "SQLi", "50.00%", "临期证书"} {
			if !strings.Contains(msg.Message, value) {
				t.Errorf("missing %s: %s", value, msg.Message)
			}
		}
		calls.Add(1)
	}))
	defer hook.Close()
	f.s.Record("site-1", true, time.Millisecond)
	f.s.Record("site-1", false, time.Millisecond)
	f.s.Publish(model.AttackEvent{ClientIP: "192.0.2.4", Engine: "coraza", AttackType: "SQLi", Action: "blocked"})
	f.call("PUT", "/system/settings", fmt.Sprintf(`{"alert_webhook_url":%q,"alert_webhook_type":"generic","digest_enabled":true,"digest_schedule":"weekly","digest_hour":9}`, hook.URL), 200)
	f.call("POST", "/system/settings/test-digest", "", 200)
	day := time.Now()
	for day.Weekday() != time.Monday {
		day = day.AddDate(0, 0, -1)
	}
	day = time.Date(day.Year(), day.Month(), day.Day(), 9, 0, 0, 0, time.Local)
	for _, d := range []time.Duration{-24 * time.Hour, -time.Hour, 0, time.Minute} {
		if err := f.s.scheduledDigest(day.Add(d)); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("manual + one scheduled digest expected; got %d", calls.Load())
	}
}
