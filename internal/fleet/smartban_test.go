package fleet

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"mogate/internal/engine/smartban"
	"mogate/internal/model"
)

func TestSmartBanAgentRoundTrip(t *testing.T) {
	hub, first, second := smartban.New(), smartban.New(), smartban.New()
	sites := map[string]bool{"shared": true}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkAuth(t, r)
		var hb model.FleetHeartbeatRequest
		if err := json.NewDecoder(r.Body).Decode(&hb); err != nil || hb.Smart == nil || len(hb.DynamicBans) != 0 {
			t.Error("invalid heartbeat", err)
			w.WriteHeader(400)
			return
		}
		if err := hub.Merge(hb.Smart.Items, sites); err != nil {
			t.Error(err)
		}
		reply(w, model.FleetHeartbeatResponse{Smart: hub.Page(hb.Smart.Cursor, sites)})
	}))
	defer srv.Close()
	agent := func(g *smartban.Guard) *Agent {
		return testAgent(t, srv.URL, AgentOptions{SmartPage: g.Page, SmartNetworks: g.Networks, MergeSmart: g.Merge})
	}
	a, b := agent(first), agent(second)
	beat := func(nodes ...*Agent) {
		for _, node := range nodes {
			if err := node.heartbeat(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
	}
	const ip = "192.0.2.5"
	for range 5 {
		first.Record("shared", ip, model.Verdict{Engine: "semantic", Action: "block", AttackType: "SQLi"})
	}
	beat(a, b, a)
	if second.Check("shared", ip).StatusCode != 403 || second.Check("private", ip).Action != "" || len(hub.Rows()[0].History) != 1 {
		t.Fatal("incorrect shared ban")
	}
	if _, err := hub.Release("shared", ip, hub.Rows()[0].Changed); err != nil {
		t.Fatal(err)
	}
	beat(b, a, b)
	for _, g := range []*smartban.Guard{first, second, hub} {
		if g.Check("shared", ip).Action != "" {
			t.Fatal("stale decision after release")
		}
	}
}
