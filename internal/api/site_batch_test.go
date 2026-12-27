package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"mogate/internal/model"
)

func batchSite(t *testing.T, f *fixture, id string) model.Site {
	t.Helper()
	site, err := f.s.Store.Site(id)
	if err != nil {
		t.Fatal(err)
	}
	return site
}

func batchRevision(t *testing.T, f *fixture) int64 {
	t.Helper()
	rev, err := f.s.Store.PolicyRevision()
	if err != nil {
		t.Fatal(err)
	}
	return rev
}

func TestSiteBatchIndependentSites(t *testing.T) {
	f := setup(t)
	f.call("PATCH", "/sites/site-1/mode", `{"mode":"protect","maintenance":{"allow_ips":["192.0.2.1"]}}`, 200)
	add := func() string {
		return f.call("POST", "/sites", fmt.Sprintf(`{"name":"second","domains":["demo.local"],"listen_port":%d,"enabled":false,"upstream":"https://origin.example.org","mode":"protect"}`, freePort(t)), 200)["id"].(string)
	}
	id, otherID := add(), add()
	first, second, other := batchSite(t, f, "site-1"), batchSite(t, f, id), batchSite(t, f, otherID)
	rev := batchRevision(t, f)
	body := fmt.Sprintf(`{"ids":["site-1",%q],"mode":"maintenance","expected_updated_at":{"site-1":%q,%q:%q}}`, id, first.UpdatedAt.Format(time.RFC3339Nano), id, second.UpdatedAt.Format(time.RFC3339Nano))
	if got := f.call("POST", "/sites/batch", body, 200); got["updated"] != float64(2) || len(got) != 1 {
		t.Fatal(got)
	}
	f.probe("/maintenance", 503)
	logs, err := f.s.Store.AuditLogs(1, 10, "site.batch", "")
	if err != nil || len(logs.Items) != 1 || logs.Items[0].Target != "site-1,"+id || !strings.Contains(logs.Items[0].Detail, "mode=maintenance updated=2") {
		t.Fatal(logs, err)
	}
	for _, before := range []model.Site{first, second} {
		got := batchSite(t, f, before.ID)
		if !got.UpdatedAt.After(before.UpdatedAt) {
			t.Fatal("timestamp not advanced")
		}
		before.Mode, before.UpdatedAt = "maintenance", got.UpdatedAt
		if !reflect.DeepEqual(before, got) {
			t.Fatal("batch changed unrelated fields", before.ID)
		}
	}
	f.call("POST", "/sites/batch", body, 409)
	if got := f.call("POST", "/sites/batch", fmt.Sprintf(`{"ids":[%q,"site-1"],"mode":"maintenance"}`, id), 200); got["updated"] != float64(0) || batchRevision(t, f) != rev+1 {
		t.Fatal("no-op or stale batch changed policy", got)
	}
	if got := f.call("POST", "/sites/batch", fmt.Sprintf(`{"ids":[%q,"site-1"],"enabled":false}`, id), 200); got["updated"] != float64(1) || batchRevision(t, f) != rev+2 {
		t.Fatal("wrong changed count or revision", got)
	}
	if batchSite(t, f, "site-1").Enabled || !reflect.DeepEqual(other, batchSite(t, f, otherID)) {
		t.Fatal("wrong enabled state or unselected site changed")
	}
}

func TestSiteBatchValidation(t *testing.T) {
	f := setup(t)
	before := batchSite(t, f, "site-1")
	rev := batchRevision(t, f)
	ids := make([]string, 101)
	for i := range ids {
		ids[i] = fmt.Sprint(i)
	}
	many, _ := json.Marshal(ids)
	for _, body := range []string{
		`{"ids":[],"enabled":false}`, `{"ids":` + string(many) + `,"enabled":true}`,
		`{"ids":["site-1","site-1"],"enabled":false}`, `{"ids":[" "],"mode":"protect"}`,
		`{"ids":["site-1"]}`, `{"ids":["site-1"],"enabled":false,"mode":"observe"}`,
		`{"ids":["site-1"],"mode":"bad"}`, `{"ids":["site-1"],"mode":"observe","upstream":"oops"}`,
		`{"ids":["site-1"],"mode":"bypass","expected_updated_at":{}}`,
	} {
		f.call("POST", "/sites/batch", body, 400)
	}
	f.call("POST", "/sites/batch", `{"ids":["site-1","gone"],"enabled":false}`, 404)
	draft := before
	draft.ID, draft.Enabled, draft.ImportReview = "draft", false, []string{"review"}
	if err := f.s.Store.SaveSite(draft); err != nil {
		t.Fatal(err)
	}
	f.call("POST", "/sites/batch", `{"ids":["draft"],"enabled":true}`, 400)
	draft.ID, draft.ImportReview, draft.Stream = "stream", nil, &model.StreamConfig{}
	if err := f.s.Store.SaveSite(draft); err != nil {
		t.Fatal(err)
	}
	f.call("POST", "/sites/batch", `{"ids":["site-1","stream"],"mode":"observe"}`, 400)
	if !reflect.DeepEqual(before, batchSite(t, f, "site-1")) || batchSite(t, f, "draft").Enabled || batchRevision(t, f) != rev {
		t.Fatal("invalid batch applied")
	}
}

func TestSiteBatchPermissions(t *testing.T) {
	f := setup(t)
	admin := f.token
	payload := fmt.Sprintf(`{"name":"managed","domains":["app.test"],"listen_port":%d,"listen_addresses":["127.0.0.1"],"enabled":false,"upstream":"https://origin.example.org","mode":"protect"}`, freePort(t))
	id := f.call("POST", "/sites", payload, 200)["id"].(string)
	enable := fmt.Sprintf(`{"ids":[%q],"enabled":true}`, id)
	observe := fmt.Sprintf(`{"ids":["site-1",%q],"mode":"observe"}`, id)
	for _, role := range []string{"auditor", "operator"} {
		f.token = admin
		f.call("POST", "/system/users", fmt.Sprintf(`{"username":%q,"password":"ops-password","role":%q}`, role, role), 200)
		f.token = f.call("POST", "/auth/login", fmt.Sprintf(`{"username":%q,"password":"ops-password"}`, role), 200)["token"].(string)
		f.call("POST", "/sites/batch", enable, 403)
		if role == "auditor" {
			f.call("POST", "/sites/batch", observe, 403)
		} else {
			f.call("POST", "/sites/batch", observe, 200)
		}
	}
	f.token = admin
	f.call("POST", "/emergency/enable", `{"site_ids":["site-1"],"enable_challenge":false,"tighten_cc":false}`, 200)
	f.call("POST", "/sites/batch", fmt.Sprintf(`{"ids":[%q,"site-1"],"mode":"bypass"}`, id), 409)
	f.s.SetFleetManaged(&model.FleetAgentConfig{NodeID: "managed"})
	f.call("POST", "/sites/batch", enable, 403)
	if got := batchSite(t, f, id); got.Enabled || got.Mode != "observe" {
		t.Fatal("restricted batch applied")
	}
}

func TestSiteBatchRollback(t *testing.T) {
	f := setup(t)
	f.call("PATCH", "/sites/site-1/mode", `{"mode":"protect","maintenance":{"allow_ips":["192.0.2.1"]}}`, 200)
	payload := fmt.Sprintf(`{"name":"same","domains":["app.test"],"listen_port":%d,"enabled":false,"upstream":"https://origin.example.org","mode":"protect"}`, freePort(t))
	a := f.call("POST", "/sites", payload, 200)["id"].(string)
	b := f.call("POST", "/sites", payload, 200)["id"].(string)
	rev := batchRevision(t, f)
	f.call("POST", "/sites/batch", fmt.Sprintf(`{"ids":[%q,%q],"enabled":true}`, a, b), 400)
	if batchSite(t, f, a).Enabled || batchSite(t, f, b).Enabled {
		t.Fatal("conflicting listeners enabled")
	}
	db, err := sql.Open("sqlite", filepath.Join(f.s.Store.DataDir(), "mogate.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TRIGGER fail_revision BEFORE UPDATE ON fleet_state BEGIN SELECT RAISE(ABORT,'roll back batch'); END`); err != nil {
		t.Fatal(err)
	}
	f.call("POST", "/sites/batch", fmt.Sprintf(`{"ids":["site-1",%q],"mode":"maintenance"}`, a), 500)
	if batchSite(t, f, a).Mode != "protect" || batchSite(t, f, "site-1").Mode != "protect" || batchRevision(t, f) != rev {
		t.Fatal("failed revision bump leaked site updates")
	}
	f.probe("/unchanged", 200)
}

func TestSiteBatchConcurrentSelection(t *testing.T) {
	f := setup(t)
	stamp, _ := json.Marshal(batchSite(t, f, "site-1").UpdatedAt)
	rev := batchRevision(t, f)
	status := make(chan int, 2)
	for _, mode := range []string{"observe", "maintenance"} {
		go func() {
			body := fmt.Sprintf(`{"ids":["site-1"],"mode":%q,"expected_updated_at":{"site-1":%s}}`, mode, stamp)
			req := httptest.NewRequest("POST", "/api/v1/sites/batch", strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+f.token)
			w := httptest.NewRecorder()
			f.s.ServeHTTP(w, req)
			status <- w.Code
		}()
	}
	a, b := <-status, <-status
	if min(a, b) != 200 || max(a, b) != 409 || batchRevision(t, f) != rev+1 {
		t.Fatal(a, b)
	}
}

func TestSiteBatchMaxSelectionAudit(t *testing.T) {
	f := setup(t)
	site := batchSite(t, f, "site-1")
	site.Enabled = false
	ids := make([]string, 100)
	for i := range ids {
		ids[i] = model.NewID("site")
		site.ID = ids[i]
		if err := f.s.Store.SaveSite(site); err != nil {
			t.Fatal(err)
		}
	}
	body, _ := json.Marshal(ids)
	got := f.call("POST", "/sites/batch", fmt.Sprintf(`{"ids":%s,"mode":"bypass"}`, body), 200)
	if got["updated"] != float64(len(ids)) {
		t.Fatal(got)
	}
	logs, err := f.s.Store.AuditLogs(1, 10, "site.batch", ids[len(ids)-1])
	if err != nil || len(logs.Items) != 1 || logs.Items[0].Target != strings.Join(ids, ",") {
		t.Fatal("batch audit omitted targets", err)
	}
}
