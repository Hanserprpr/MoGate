package storage

import (
	"fmt"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestLoopbackDashboardScope(t *testing.T) {
	s := openStore(t, t.TempDir())
	now := time.Now().UTC()
	put := func(ip, node string, count int, at time.Time) {
		t.Helper()
		// The public can reproduce both a test URI and its visible vector.
		// Neither is authority to exclude a real external IP.
		e := model.AttackEvent{ClientIP: ip, NodeID: node, RepeatCount: count, Timestamp: at, Engine: "custom", URI: "/__mogate_selftest__", Headers: map[string]string{"X-MoGate-Self-Test": "scanner"}}
		if !s.Enqueue(e) {
			t.Fatal("event dropped")
		}
	}
	for _, ip := range []string{"127.0.0.1", "127.255.255.255", "::1", "0:0:0:0:0:0:0:1", "::ffff:127.1.2.3", "::FFFF:7f0a:0"} {
		put(ip, "", 100, now)
	}
	put("127.0.0.1", "edge", 18, now)
	put("::1", "edge", 1000, now.Add(-24*time.Hour))
	put("10.0.0.1", "edge", 12, now)
	for i := 1; i <= 11; i++ {
		put(fmt.Sprintf("192.0.2.%d", i), "", i, now)
	}
	check(t, s.Flush())
	for _, tc := range []struct {
		node                     string
		excluded, distinct, hits int64
		ranked                   int
		first                    string
	}{{"", 618, 12, 696, 10, "10.0.0.1"}, {"local", 600, 11, 666, 10, "192.0.2.11"}, {"edge", 18, 1, 30, 1, "10.0.0.1"}} {
		o, err := s.OverviewForNode(now.Add(-time.Hour), tc.node)
		check(t, err)
		if o.ExcludedIPHits != tc.excluded || o.KPI.UniqueAttackIPs != tc.distinct || len(o.TopIPs) != tc.ranked || o.TopIPs[0].IP != tc.first ||
			len(o.EngineBreakdown) != 1 || o.EngineBreakdown[0].Count != tc.hits || len(o.TopPaths) != 1 || o.TopPaths[0].Count != tc.hits {
			t.Fatal(tc, o)
		}
	}
	if page, err := s.Events(model.EventFilter{}); err != nil || page.Total != 20 {
		t.Fatal("lost audit rows", page.Total, err)
	}
}
