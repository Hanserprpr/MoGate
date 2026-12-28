package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"mogate/internal/engine"
	"mogate/internal/engine/vibeguard"
	"mogate/internal/model"
)

func TestFleetConcurrentJoinAndRevision(t *testing.T) {
	s := openStore(t, t.TempDir())
	now := time.Now().UTC()
	tok := model.FleetJoinToken{ID: "join", TokenHash: "secret", NameHint: "edge", Group: "east",
		CreatedBy: "admin", CreatedAt: now, ExpiresAt: now.Add(time.Minute)}
	check(t, s.CreateFleetJoinToken(tok))
	duplicate := tok
	duplicate.ID = "another"
	if err := s.CreateFleetJoinToken(duplicate); err == nil {
		t.Fatal("allowed multiple uses of the same credential")
	}
	tokens, err := s.FleetJoinTokens()
	check(t, err)
	public := tok
	public.TokenHash = ""
	if len(tokens) != 1 || tokens[0] != public {
		t.Fatal("incorrect join metadata or exposed token hash")
	}
	const workers = 12
	var wg sync.WaitGroup
	revisions := make(chan int64, workers)
	for range workers {
		wg.Go(func() {
			rev, err := s.BumpPolicyRevision()
			if err != nil {
				t.Error(err)
				return
			}
			revisions <- rev
		})
	}
	wg.Wait()
	close(revisions)
	seen := map[int64]bool{}
	for rev := range revisions {
		if seen[rev] || rev < 2 || rev > workers+1 {
			t.Fatalf("non-atomic policy bump %d", rev)
		}
		seen[rev] = true
	}
	if len(seen) != workers {
		t.Fatal("lost policy update")
	}
	winners := make(chan string, workers)
	for i := range workers {
		wg.Go(func() {
			node := model.FleetNode{ID: fmt.Sprintf("node-%d", i), TokenHash: "node-secret"}
			rev, err := s.ConsumeFleetJoinToken(tok.TokenHash, now, node)
			if errors.Is(err, ErrNotFound) {
				return
			}
			if err != nil || rev != workers+1 {
				t.Errorf("registration returned %d, %v", rev, err)
				return
			}
			winners <- node.ID
		})
	}
	wg.Wait()
	if len(winners) != 1 {
		t.Fatalf("%d registrations for one token", len(winners))
	}
	id := <-winners
	tokens, err = s.FleetJoinTokens()
	check(t, err)
	nodes, err := s.FleetNodes()
	check(t, err)
	if len(tokens) != 1 || tokens[0].UsedByNode != id || tokens[0].UsedAt == nil || !tokens[0].UsedAt.Equal(now) ||
		tokens[0].TokenHash != "" || len(nodes) != 1 || nodes[0].ID != id || nodes[0].DesiredRevision != workers+1 || nodes[0].TokenHash != "" {
		t.Fatal("registration and token history disagree")
	}
}

func TestFleetJoinRollbackExpiryAndRevocation(t *testing.T) {
	s := openStore(t, t.TempDir())
	now := time.Now().UTC()
	node := model.FleetNode{ID: "node", TokenHash: "node-hash"}
	for _, id := range []string{"first", "retry", "revoked"} {
		check(t, s.CreateFleetJoinToken(model.FleetJoinToken{ID: id, TokenHash: id, ExpiresAt: now.Add(time.Nanosecond)}))
	}
	check(t, s.DeleteFleetJoinToken("revoked"))
	for _, id := range []string{"unknown", "revoked"} {
		if _, err := s.ConsumeFleetJoinToken(id, now, node); !errors.Is(err, ErrNotFound) {
			t.Fatal("accepted revoked or unknown token", id, err)
		}
	}
	if _, err := s.ConsumeFleetJoinToken("first", now.Add(time.Nanosecond), node); !errors.Is(err, ErrNotFound) {
		t.Fatal("token remained usable at its expiration time", err)
	}
	_, err := s.ConsumeFleetJoinToken("first", now, node)
	check(t, err)
	if _, err = s.ConsumeFleetJoinToken("retry", now, node); err == nil {
		t.Fatal("overwrote registered node")
	}
	node.ID = "second"
	_, err = s.ConsumeFleetJoinToken("retry", now, node)
	check(t, err)
	if _, err = s.ConsumeFleetJoinToken("first", now, node); !errors.Is(err, ErrNotFound) {
		t.Fatal("reused token", err)
	}
}

func TestFleetNodeLifecycle(t *testing.T) {
	dir := t.TempDir()
	s := openStore(t, dir)
	now := time.Now().UTC()
	check(t, s.CreateFleetJoinToken(model.FleetJoinToken{ID: "join", TokenHash: "hash", ExpiresAt: now.Add(time.Minute)}))
	node := model.FleetNode{ID: "edge", Name: "before", Group: "west", TokenHash: "secret", CreatedAt: now, Status: "offline"}
	rev, err := s.ConsumeFleetJoinToken("hash", now, node)
	check(t, err)
	if rev != 1 {
		t.Fatal(rev)
	}
	for _, wrong := range []string{"", "secreX", "secret-long"} {
		if n, err := s.AuthenticateFleetNode(node.ID, wrong); !errors.Is(err, ErrNotFound) || n.ID != "" {
			t.Fatal("failed authentication returned node data", err)
		}
	}
	n, err := s.AuthenticateFleetNode(node.ID, node.TokenHash)
	check(t, err)
	if n.LastSeenAt != nil || n.Status != "offline" || n.Name != node.Name || n.Group != node.Group || n.TokenHash != "" {
		t.Fatal(n)
	}
	rev, err = s.BumpPolicyRevision()
	check(t, err)
	check(t, s.RequestFleetNodeSync(node.ID))
	n, err = s.UpdateFleetNodeMeta(node.ID, "after", "east")
	check(t, err)
	if n.Name != "after" || n.Group != "east" || !n.SyncRequested || n.DesiredRevision != rev {
		t.Fatal(n)
	}
	hb := model.FleetHeartbeatRequest{Version: "v1", EngineVersion: "e1", OSArch: "linux/arm64", AppliedRevision: rev - 1,
		CPUPercent: 23.5, MemoryRSSMB: 143.25, QPS: 12.5, BlockedPS: 2.25, ActiveSites: 3, LastError: "sync failed",
		DLPStats: model.DLPStats{Inspected: 345, Blocked: 2, Masked: 4, StrictBlocked: 1}}
	seen := now.Add(time.Second)
	n, err = s.UpdateFleetNodeHeartbeat(node.ID, "192.0.2.1", hb, seen)
	check(t, err)
	want := model.FleetNode{ID: node.ID, Name: "after", Group: "east", Status: "error", IP: "192.0.2.1", CreatedAt: now, LastSeenAt: &seen,
		AppliedRevision: rev - 1, DesiredRevision: rev, SyncRequested: true, Version: hb.Version, EngineVersion: hb.EngineVersion, OSArch: hb.OSArch,
		CPUPercent: hb.CPUPercent, MemoryRSSMB: hb.MemoryRSSMB, QPS: hb.QPS, BlockedPS: hb.BlockedPS, ActiveSites: hb.ActiveSites,
		LastError: hb.LastError, DLPStats: hb.DLPStats}
	if !reflect.DeepEqual(n, want) {
		t.Fatalf("heartbeat = %+v, want %+v", n, want)
	}
	check(t, s.Close())
	s = openStore(t, dir)
	n, err = s.FleetNode(node.ID)
	check(t, err)
	if !reflect.DeepEqual(n, want) {
		t.Fatal("heartbeat not persisted", n)
	}
	hb.LastError = ""
	for _, applied := range []int64{rev, rev + 1} {
		check(t, s.RequestFleetNodeSync(node.ID))
		hb.AppliedRevision = applied
		n, err = s.UpdateFleetNodeHeartbeat(node.ID, "192.0.2.2", hb, now.Add(time.Minute))
		check(t, err)
		if n.SyncRequested || n.Status != "online" || n.LastError != "" || n.IP != "192.0.2.2" || n.AppliedRevision != applied {
			t.Fatal(n)
		}
	}
	check(t, s.DeleteFleetNode(node.ID))
	_, authErr := s.AuthenticateFleetNode(node.ID, node.TokenHash)
	_, metaErr := s.UpdateFleetNodeMeta(node.ID, "", "")
	_, hbErr := s.UpdateFleetNodeHeartbeat(node.ID, "", hb, now)
	for _, err := range []error{authErr, metaErr, hbErr, s.RequestFleetNodeSync(node.ID), s.DeleteFleetNode(node.ID)} {
		if !errors.Is(err, ErrNotFound) {
			t.Fatal("expected missing node", err)
		}
	}
}

func TestFleetCredentialsAndWireFormat(t *testing.T) {
	for _, v := range []any{model.FleetNode{TokenHash: "private"}, model.FleetJoinToken{TokenHash: "private"}} {
		b, err := json.Marshal(v)
		check(t, err)
		if strings.Contains(string(b), "private") || strings.Contains(string(b), "token_hash") {
			t.Fatal("credential hash serialized")
		}
	}
	b, err := json.Marshal(model.FleetHeartbeatResponse{BansHash: "empty", GlobalBansChanged: true})
	check(t, err)
	if !strings.Contains(string(b), `"global_bans_changed":true`) || strings.Contains(string(b), `"global_bans":`) {
		t.Fatal("clear and unchanged sets must be distinguishable", string(b))
	}
	b, err = json.Marshal(model.FleetHeartbeatRequest{KnownBansHash: "known"})
	check(t, err)
	if !strings.Contains(string(b), `"known_bans_hash":"known"`) || strings.Contains(string(b), "dynamic_bans") {
		t.Fatal(string(b))
	}
	b, err = json.Marshal(model.FleetNodeSettings{})
	check(t, err)
	for _, forbidden := range []string{"cluster", "admin_allow_ips", "webhook", "prometheus_token"} {
		if strings.Contains(string(b), forbidden) {
			t.Fatal("local setting included in snapshot", forbidden)
		}
	}
	s := openStore(t, t.TempDir())
	file := filepath.Join(s.DataDir(), "fleet-agent.json")
	check(t, os.WriteFile(file, []byte("{}"), 0644))
	cfg := model.FleetAgentConfig{HubURL: "https://hub.example", NodeID: "edge", NodeName: "east", NodeToken: "private", HubCertPin: "pin", JoinedAt: time.Now().UTC()}
	check(t, s.SaveFleetAgentConfig(cfg))
	info, err := os.Stat(file)
	check(t, err)
	got, err := s.LoadFleetAgentConfig()
	check(t, err)
	if info.Mode().Perm() != 0600 || got != cfg {
		t.Fatal("unexpected credential file permissions or content")
	}
}

func TestFleetEventsAndOverview(t *testing.T) {
	s := openStore(t, t.TempDir())
	site, err := s.Site("site-1")
	check(t, err)
	for _, target := range []string{"*", "east", ""} {
		site.NodeID = target
		check(t, s.SaveSite(site))
		got, err := s.Site(site.ID)
		check(t, err)
		if got.NodeID != target {
			t.Fatal("site target not retained", got.NodeID)
		}
	}
	now := time.Now().UTC()
	base := model.AttackEvent{Timestamp: now, SiteID: site.ID, SiteName: site.Name, ClientIP: "192.0.2.1", Country: "CN",
		Engine: "coraza", RuleID: "942100", Action: "blocked", AttackType: "SQLi", URI: "/login?q=1", RawRequest: "raw"}
	add := func(node, name string, count int) string {
		t.Helper()
		e := base
		e.NodeID, e.NodeName, e.RepeatCount = node, name, count
		if !s.EnqueueLive(&e) {
			t.Fatal("event dropped")
		}
		return e.ID
	}
	s.Record(site.ID, true, time.Millisecond)
	local := add("", "", 1)
	east := add("east", "East_%", 2)
	west := add("west", "West", 3)
	if east == west || east == local || west == local {
		t.Fatal("cross-node aggregation")
	}
	check(t, s.Flush())
	if east != add("east", "East_%", 4) || east == add("east", "Renamed", 1) {
		t.Fatal("flood key lost node attribution")
	}
	check(t, s.Flush())
	e, err := s.Event(east)
	check(t, err)
	if e.NodeID != "east" || e.NodeName != "East_%" || e.RawRequest != "raw" || e.RepeatCount != 6 ||
		e.Summary().NodeID != e.NodeID || e.Summary().NodeName != e.NodeName {
		t.Fatal("event detail or summary mismatch", e)
	}
	for _, tc := range []struct {
		node, q string
		rows    int64
		id      string
	}{
		{"", "", 4, ""}, {"local", "", 1, local}, {"east", "", 2, ""}, {"", "east_%", 1, east}, {"west", "", 1, west},
		{"east", "west", 0, ""}, {"missing", "", 0, ""},
	} {
		page, err := s.Events(model.EventFilter{NodeID: tc.node, Q: tc.q, Engine: base.Engine, Start: now, End: now})
		check(t, err)
		if page.Total != tc.rows || int64(len(page.Items)) != tc.rows || (tc.id != "" && page.Items[0].ID != tc.id) {
			t.Fatal(tc, page)
		}
	}
	since := now.Add(-time.Hour)
	all, err := s.Overview(since)
	check(t, err)
	for node, hits := range map[string]int64{"": 11, "local": 1, "east": 7, "west": 3} {
		o, err := s.OverviewForNode(since, node)
		check(t, err)
		if node == "" && !reflect.DeepEqual(o, all) {
			t.Fatal("unfiltered overview changed")
		}
		if o.KPI.UniqueAttackIPs != 1 || len(o.TopIPs) != 1 || o.TopIPs[0].Count != hits || o.GeoDistribution[0].Count != hits ||
			o.TopPaths[0].Count != hits || o.AttackTypes[0].Count != hits || o.EngineBreakdown[0].Count != hits {
			t.Fatal(node, o)
		}
		localTraffic := node == "" || node == "local"
		if (o.KPI.TotalRequests == 1) != localTraffic || (len(o.Timeline) == 1) != localTraffic {
			t.Fatal("incorrect attribution of local metrics", node, o.KPI)
		}
	}
	missing, err := s.OverviewForNode(since, "missing")
	check(t, err)
	if missing.KPI.UniqueAttackIPs != 0 || len(missing.TopIPs) != 0 || len(missing.EngineBreakdown) != 0 {
		t.Fatal(missing)
	}
}

func TestFleetBanPipeline(t *testing.T) {
	p := engine.New()
	defer p.Close()
	const ip = "192.0.2.1"
	site := model.Site{ID: "site", VibeGuard: model.VibeGuardConfig{Enabled: true, AdaptiveBan: true, AdaptiveThreshold: 2, AdaptiveBanSec: 60, BlockDebugEndpoints: true}}
	policy := model.Policy{IPRules: []model.IPRule{{ID: "manual", IPCIDR: ip, ListType: "whitelist"}}}
	check(t, engine.Validate(policy))
	check(t, p.Reload(policy))
	inspect := func() model.Verdict {
		return p.Inspect(site, httptest.NewRequest("GET", "/debug/pprof", nil), ip)
	}
	ban := model.FleetBan{IPCIDR: "192.0.2.0/24", Reason: "shared", ExpiresAt: time.Now().Add(time.Minute)}
	check(t, p.SetFleetBans([]model.FleetBan{ban}))
	if v := inspect(); v.Action != "allow" || v.RuleID != "manual" {
		t.Fatal(v)
	}
	check(t, p.Reload(model.Policy{}))
	publish, err := p.PrepareFeeds([]model.IPRule{{ID: "feed", IPCIDR: ip, ListType: "blacklist"}})
	check(t, err)
	publish()
	if v := inspect(); v.RuleID != "feed" {
		t.Fatal(v)
	}
	publish, err = p.PrepareFeeds(nil)
	check(t, err)
	publish()
	if p.SetFleetBans([]model.FleetBan{{IPCIDR: "invalid", ExpiresAt: ban.ExpiresAt}}) == nil {
		t.Fatal("accepted malformed fleet ban")
	}
	if v := inspect(); v.RuleID != "fleet-"+ban.IPCIDR || v.Engine != "ipfilter" || v.Action != "block" || v.RuleMsg != ban.Reason || len(p.DynamicBans()) != 0 {
		t.Fatal("invalid replacement disturbed active bans or re-exported them", v)
	}
	ban.ExpiresAt = time.Now().Add(-time.Second)
	check(t, p.SetFleetBans([]model.FleetBan{ban}))
	var callbacks []model.FleetBan
	p.SetOnDynamicBan(func(b model.FleetBan) {
		callbacks = append(callbacks, b)
		if got := p.DynamicBans(); len(got) != 1 || got[0] != b {
			t.Error("callback must observe committed ban outside guard mutex")
		}
	})
	for range 2 {
		if v := inspect(); v.RuleID != "vibe-debug-endpoint" {
			t.Fatal(v)
		}
	}
	if v := inspect(); v.RuleID != "vibe-adaptive-ban" || len(callbacks) != 1 || callbacks[0].IPCIDR != ip ||
		callbacks[0].Source != "vibeguard" || callbacks[0].Reason != "Vibe Guard 自动封禁" {
		t.Fatal(v, callbacks)
	}
	p.SetOnDynamicBan(nil)
	check(t, p.SetFleetBans(nil))
}

func TestFleetActiveBanLimitAndConcurrentExport(t *testing.T) {
	g := vibeguard.New()
	site := model.Site{ID: "long", VibeGuard: model.VibeGuardConfig{Enabled: true, AdaptiveBan: true, AdaptiveThreshold: 2, AdaptiveBanSec: 600}}
	record := func(site model.Site, ip string) {
		for range 2 {
			g.RecordBlock(site, ip, "coraza")
		}
	}
	const ip = "192.0.2.1"
	record(site, ip)
	long := g.ActiveBans()[0]
	site.ID, site.VibeGuard.AdaptiveBanSec = "short", 60
	for i := range 4096 {
		record(site, fmt.Sprintf("2001:db8::%x", i))
	}
	record(site, ip)
	bans := g.ActiveBans()
	if len(bans) != 4096 || bans[0] != long {
		t.Fatal("export must keep the longest expiration even beyond the cap")
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			g.SetOnBan(func(model.FleetBan) { _ = g.ActiveBans() })
			record(site, fmt.Sprintf("198.51.100.%d", i))
			g.SetOnBan(nil)
			_ = g.ActiveBans()
		})
	}
	wg.Wait()
}

func TestFleetBanExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := vibeguard.New()
		site := model.Site{ID: "site", VibeGuard: model.VibeGuardConfig{
			Enabled: true, AdaptiveBan: true, AdaptiveThreshold: 2, AdaptiveBanSec: 1,
		}}
		const ip = "192.0.2.10"
		var callbacks int
		g.SetOnBan(func(model.FleetBan) { callbacks++ })
		for range 2 {
			for range 3 {
				g.RecordBlock(site, ip, "custom")
			}
			if len(g.ActiveBans()) != 1 {
				t.Fatal("missing active ban")
			}
			time.Sleep(time.Second)
			if len(g.ActiveBans()) != 0 {
				t.Fatal("exported expired ban")
			}
		}
		if callbacks != 2 {
			t.Fatal("expected one callback per new ban", callbacks)
		}
	})
}

func TestFleetJoinDefaultsAtomic(t *testing.T) {
	dir := t.TempDir()
	s := openStore(t, dir)
	tok := model.FleetJoinToken{ID: "first", TokenHash: "hash", ExpiresAt: time.Now().Add(time.Minute)}
	want := model.FleetJoinDefaults{HubURL: "https://proxy.example", TLSMode: "https"}
	check(t, s.CreateFleetJoinTokenWithDefaults(tok, &want))
	check(t, s.Close())
	s = openStore(t, dir)
	_, err := s.db.Exec(`CREATE TRIGGER reject_defaults BEFORE UPDATE ON system_settings
 WHEN NEW.id='fleet_join_defaults' BEGIN SELECT RAISE(ABORT,'reject'); END;`)
	check(t, err)
	tok.ID, tok.TokenHash = "second", "hash2"
	if err := s.CreateFleetJoinTokenWithDefaults(tok, &model.FleetJoinDefaults{HubURL: "https://other.example", TLSMode: "hub_pin"}); err == nil {
		t.Fatal("failed settings write must abort token creation")
	}
	got, err := s.FleetJoinDefaults()
	check(t, err)
	tokens, err := s.FleetJoinTokens()
	check(t, err)
	if got != want || len(tokens) != 1 || tokens[0].ID != "first" {
		t.Fatal("lost defaults or created an orphan token")
	}
}
