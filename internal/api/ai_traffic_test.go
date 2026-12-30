package api

import (
	"testing"
	"time"

	"mogate/internal/model"
)

func TestAITrafficReport(t *testing.T) {
	f := setup(t)
	const path = "/dashboard/ai-traffic"
	f.call("GET", path+"?range=30d", "", 400)
	f.call("GET", path+"?platform=unknown", "", 404)
	f.call("GET", path+"?site_id=missing", "", 404)
	if got := f.call("GET", path, "", 200); len(got["items"].([]any)) != 0 {
		t.Fatal(got)
	}
	record := func(key string, blocked, tagged bool) {
		status := 200
		if blocked {
			status = 403
		}
		f.s.Store.RecordTiming("site-1", blocked, model.RequestTiming{Status: status, Total: time.Millisecond, AI: model.AISample{Channel: key, Tagged: tagged}})
	}
	record("Meta-WebIndexer", false, false)
	record("ref:OpenAI", false, false)
	record("ref:OpenAI", true, false)
	record("GPTBot", true, false)
	f.call("GET", path, "", 200)
	record("ref:OpenAI", false, true)
	got := f.call("GET", path+"?site_id=site-1&platform=OpenAI&range=7d", "", 200)
	items := got["items"].([]any)
	if len(items) != 2 || items[0].(map[string]any)["requests"] != float64(2) || items[0].(map[string]any)["tagged"] != float64(1) || items[1].(map[string]any)["blocked"] != float64(1) {
		t.Fatal(got)
	}
	f.token = ""
	f.call("GET", path, "", 401)
}
