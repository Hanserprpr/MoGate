package api

import (
	"fmt"
	"testing"
	"time"

	"mogate/internal/engine/smartban"
	"mogate/internal/model"
)

func TestSmartBanLifecycle(t *testing.T) {
	f := setup(t)
	const endpoint = "/rules/smart-bans"
	f.call("PUT", "/sites/site-1", `{"mode":"protect","smart_ban":true,"vibe_guard":{"enabled":true,"adaptive_ban":true,"adaptive_threshold":2,"block_debug_endpoints":true}}`, 200)
	for range 9 {
		f.probe("/swagger", 403)
	}
	f.probe("/ok", 200)
	f.probe("/swagger", 403)
	f.probe("/ok", 403)
	b := f.s.pipeline.Smart.Rows()[0]
	if rows, err := f.s.activeSmart("local"); err != nil || len(rows) != 1 {
		t.Fatal("dashboard count", err, rows)
	}
	if b.IP != "127.0.0.1" || b.Until-b.Changed != 900000 || len(f.s.pipeline.DynamicBans()) != 0 {
		t.Fatal(b)
	}
	g := smartban.New()
	if err := g.Open(f.s.Store); err != nil || g.Check(b.SiteID, b.IP).Action != "block" {
		t.Fatal("restore", err)
	}
	f.call("GET", endpoint, "", 200)
	payload := fmt.Sprintf(`{"site_id":"site-1","address":%q,"changed":%d,"confirm":%q}`, b.IP, b.Changed, b.IP)
	f.call("POST", endpoint+"/confirm", payload, 400)
	allow := f.call("POST", "/rules/ip", `{"list_type":"whitelist","ip_cidr":"127.0.0.1"}`, 200)
	f.probe("/ok", 200)
	if rows, err := f.s.activeSmart("local"); err != nil || len(rows) != 0 {
		t.Fatal("whitelist overlay", err, rows)
	}
	f.call("DELETE", "/rules/ip/"+allow["id"].(string), "", 200)
	f.probe("/ok", 403)
	f.call("POST", endpoint+"/release", payload, 200)
	f.call("POST", endpoint+"/release", payload, 409)
	f.probe("/ok", 200)
	g = smartban.New()
	if err := g.Open(f.s.Store); err != nil || g.Check(b.SiteID, b.IP).Action != "" || len(g.Rows()[0].History) != 1 {
		t.Fatal("restore release", err)
	}
}

func TestSmartBanConfirmation(t *testing.T) {
	f := setup(t)
	f.call("PUT", "/system/settings", `{"real_ip_mode":"xff"}`, 200)
	f.call("PUT", "/sites/site-1", `{"mode":"protect","smart_ban":true}`, 200)
	now := time.Now().UnixMilli()
	b := model.SmartBan{IP: "192.0.2.6", SiteID: "site-1", Changed: now, Until: now + 2592000000}
	for i := 9; i >= 0; i-- {
		b.History = append(b.History, now-int64(i)*86400000)
	}
	if err := f.s.pipeline.Smart.Merge([]model.SmartBan{b}, nil); err != nil {
		t.Fatal(err)
	}
	const endpoint = "/rules/smart-bans/confirm"
	f.call("POST", "/rules/ip", `{"list_type":"blacklist","ip_cidr":"192.0.2.4"}`, 400)
	f.call("POST", "/events/no-event/ban-ip", `{"duration_seconds":0}`, 400)
	f.call("POST", endpoint, `{"site_id":"site-1","address":"127.0.0.1"}`, 400)
	rules, err := f.s.Store.IPRules()
	if err != nil || len(rules) != 0 {
		t.Fatal("automatic permanent", err, rules)
	}
	payload := fmt.Sprintf(`{"site_id":"site-1","address":%q,"confirm":%q,"changed":%d}`, b.IP, b.IP, now)
	v := f.call("POST", endpoint, payload, 200)
	if v["expires_at"] != nil || v["site_id"] != "site-1" || v["source"] != "smartban" {
		t.Fatal(v)
	}
	f.call("POST", endpoint, payload, 409)
	f.visit("/ok", b.IP, "", nil, 403)
	f.call("DELETE", "/rules/ip/"+v["id"].(string), "", 200)
	f.visit("/ok", b.IP, "", nil, 200)
	g := smartban.New()
	if err := g.Open(f.s.Store); err != nil || g.Rows()[0].Until != 0 {
		t.Fatal("promotion not durable", err)
	}
	const prefix = `{"site_id":"site-1","address":"192.0.2.0/24","confirm":"192.0.2.0/24"}`
	f.call("POST", endpoint, prefix, 409)
	for i := range 20 {
		for range 5 {
			f.s.pipeline.Smart.Record("site-1", fmt.Sprintf("192.0.2.%d", i+1), model.Verdict{Engine: "semantic", AttackType: "SQLi", Action: "block"})
		}
	}
	v = f.call("POST", endpoint, prefix, 200)
	if v["expires_at"] == nil || v["duration_seconds"] != float64(1800) {
		t.Fatal(v)
	}
}

func TestSmartBanHeartbeat(t *testing.T) {
	f := setup(t)
	a, b := joinPeer(f, "smart-a"), joinPeer(f, "smart-b")
	f.call("PUT", "/sites/site-1", fmt.Sprintf(`{"mode":"protect","node_id":%q,"smart_ban":true}`, a.NodeID), 200)
	now := time.Now().UnixMilli()
	req := model.FleetHeartbeatRequest{Smart: &model.SmartPage{Items: []model.SmartBan{{SiteID: "site-1", IP: "192.0.2.3", Changed: now, Until: now + 9999999}}}}
	if len(heartbeat(f, b, req).Smart.Items) != 0 || len(f.s.pipeline.Smart.Rows()) != 0 {
		t.Fatal("unassigned report")
	}
	r := heartbeat(f, a, req)
	if len(r.Smart.Items) != 1 || r.Smart.Items[0].Until != now+900000 || len(r.GlobalBans) > 0 {
		t.Fatal(r)
	}
	if len(heartbeat(f, b, req).Smart.Items) != 0 {
		t.Fatal("site ban leaked")
	}
	f.call("POST", "/rules/smart-bans/release", fmt.Sprintf(`{"site_id":"site-1","address":"192.0.2.3","changed":%d}`, now), 200)
	if heartbeat(f, a, req).Smart.Items[0].Until != 0 {
		t.Fatal("release was undone")
	}
}
