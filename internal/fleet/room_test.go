package fleet

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"mogate/internal/model"
)

func TestRoomAckSurvivesLostResponse(t *testing.T) {
	var beats atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkAuth(t, r)
		var req model.FleetHeartbeatRequest
		if json.NewDecoder(r.Body).Decode(&req) != nil || req.Rooms == nil {
			t.Error("missing room report")
		}
		switch beats.Add(1) {
		case 1:
			reply(w, model.FleetHeartbeatResponse{RoomClears: []model.FleetRoomClear{{ID: "clear", SiteID: "web"}}})
			return
		case 2, 3:
			if len(req.RoomAcks) != 1 || req.RoomAcks[0].ID != "clear" || !req.RoomAcks[0].Success {
				t.Error("lost acknowledgement")
			}
			if beats.Load() == 2 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		case 4:
			if len(req.RoomAcks) != 0 {
				t.Error("acknowledged twice")
			}
		}
		reply(w, struct{}{})
	}))
	t.Cleanup(s.Close)
	executions := 0
	a := testAgent(t, s.URL, AgentOptions{
		RoomReport: func() *model.FleetRoomReport { return &model.FleetRoomReport{} },
		ApplyRoomClears: func(cmds []model.FleetRoomClear) []model.FleetRoomAck {
			executions++
			return []model.FleetRoomAck{{ID: cmds[0].ID, Success: true}}
		},
	})
	for i := range 4 {
		if err := a.heartbeat(t.Context()); (err != nil) != (i == 1) {
			t.Fatalf("beat %d: %v", i, err)
		}
	}
	if executions != 1 {
		t.Fatal("unexpected execution count", executions)
	}
}
