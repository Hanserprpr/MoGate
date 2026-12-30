package proxy

import (
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"mogate/internal/model"
)

func TestBotMonitorNeverInterferes(t *testing.T) {
	m, sink := setup(t)
	var writes atomic.Int32
	site := siteFor(t, localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Origin", "ok")
		if r.Method == "POST" {
			body, _ := io.ReadAll(r.Body)
			if string(body) != "choice=answer-private" || r.URL.Path != "/quiz/submit" {
				t.Error("answer modified")
			}
			writes.Add(1)
			w.WriteHeader(201)
			io.WriteString(w, "saved")
			return
		}
		w.Header().Set("Content-Type", "text/x-component")
		io.WriteString(w, "original response")
	}))
	site.BotMonitor = model.BotMonitorConfig{Mode: "observe", Resources: 3, Requests: 3, Sequence: 3}
	site.SmartBan = true
	load(t, m, site)
	for _, id := range []string{"101", "102", "103", "104"} {
		h, body := fetchPath(t, site, "GET", "/quiz/"+id+"?secret=private", 200, "RSC", "1", "Cookie", "session=private")
		if body != "original response" || h.Get("X-Origin") != "ok" || h.Get("Set-Cookie") != "" || h.Get("X-MoGate-Event-ID") != "" {
			t.Fatal(h, body)
		}
	}
	select {
	case e := <-sink.events:
		if e.Action != "observed" || e.Engine != "botmonitor" || e.MLScore != 1 || e.StatusCode != 200 || !strings.Contains(e.RuleMsg, "RSC") || e.RawRequest != "" || len(e.Headers) != 0 {
			t.Fatal(e)
		}
	default:
		t.Fatal("missing observation")
	}
	res, body := request(t, http.DefaultClient, site, site.Domains[0], "/quiz/submit", "choice=answer-private")
	if res.StatusCode != 201 || body != "saved" || writes.Load() != 1 || sink.blocked.Load() != 0 || len(sink.events) != 0 {
		t.Fatal(res, body, writes.Load())
	}
}
