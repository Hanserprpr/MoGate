package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"mogate/internal/config"
	"mogate/internal/fleet"
	"mogate/internal/model"
)

func TestManagedImportConflictIndexes(t *testing.T) {
	// An unsupported candidate and an in-file duplicate must not offset the
	// Hub's conflict indexes. Only valid, non-conflicting sites are submitted.
	dir := t.TempDir()
	path := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(path, []byte(`
server {listen 8080; server_name unsupported.test; deny all; proxy_pass http://denied;}
server {listen 8081; server_name first.test; proxy_pass http://one;}
server {listen 8081; server_name first.test; proxy_pass http://duplicate;}
server {listen 8082; server_name conflict.test; proxy_pass http://conflict;}
server {listen 8083; server_name review.test; unknown_feature on; proxy_pass http://review;}
`), 0600); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	const nodeID = "node-example"
	hub := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch model.FleetImportRequest
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		resp := model.FleetImportResponse{NodeID: nodeID, DryRun: batch.DryRun, Conflicts: []int{}, PolicyRevision: 5}
		switch calls.Add(1) {
		case 1:
			if !batch.DryRun || len(batch.Sites) != 3 || batch.Sites[1].ListenPort != 8082 {
				t.Error("expected three selected listeners in preflight")
			}
			resp.Conflicts = []int{1}
		case 2:
			if batch.DryRun || len(batch.Sites) != 2 || batch.Sites[0].ListenPort != 8081 ||
				batch.Sites[1].ListenPort != 8083 || len(batch.Sites[1].ImportReview) == 0 ||
				batch.Sites[0].Enabled || batch.Sites[1].Enabled {
				t.Error("wrong sites or draft state on submission")
			}
			resp.Imported = 2
			resp.PolicyRevision++
		default:
			t.Error("unexpected request")
		}
		if err := json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": resp}); err != nil {
			t.Error(err)
		}
	}))
	defer hub.Close()
	agent := model.FleetAgentConfig{HubURL: hub.URL, NodeID: nodeID, NodeToken: "test-secret", HubCertPin: certSHA256(hub.Certificate().Raw)}
	if err := fleet.SaveAgentConfig(dir, agent); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MOGATE_IMPORT_EXPECT_NODE", nodeID+" "+hub.URL)
	cfg, err := config.Parse([]string{"-data-dir", dir, "-import-nginx", "-nginx-path", path, "-nginx-drafts"})
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := runAdmin(cfg, nil, &out); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 || !strings.HasPrefix(out.String(), "[受管节点] "+nodeID+" "+hub.URL+"\n") {
		t.Fatal("expected one preview followed by one submission to the bound Hub")
	}
	for _, want := range []string{"[跳过-不支持] unsupported.test", "[可导入] first.test", "[跳过-冲突] conflict.test", "[禁用草稿] review.test", "冲突 2", "主控已保存 2 个禁用站点"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in %s", want, out.String())
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "mogate.db")); !os.IsNotExist(err) {
		t.Fatal("opened a local database on managed node")
	}
}

func TestManagedImportRejectsChangedTargetAndLegacyHub(t *testing.T) {
	dir := t.TempDir()
	var calls atomic.Int32
	hub := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "test-secret", http.StatusNotFound)
	}))
	defer hub.Close()
	agent := model.FleetAgentConfig{HubURL: hub.URL, NodeID: "node-edge", NodeToken: "test-secret", HubCertPin: certSHA256(hub.Certificate().Raw)}
	if err := fleet.SaveAgentConfig(dir, agent); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(path, []byte("server { listen 80; server_name one.test; proxy_pass http://app; }"), 0600); err != nil {
		t.Fatal(err)
	}
	reject := func(expected, want string, flags ...string) {
		t.Helper()
		t.Setenv("MOGATE_IMPORT_EXPECT_NODE", expected)
		cfg, err := config.Parse(append([]string{"-data-dir", dir, "-import-nginx", "-nginx-path", path}, flags...))
		if err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		err = runAdmin(cfg, nil, &out)
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(out.String()+fmt.Sprint(err), agent.NodeToken) {
			t.Fatalf("expected sanitized failure mentioning %q", want)
		}
		if _, err := os.Stat(filepath.Join(dir, "mogate.db")); !os.IsNotExist(err) {
			t.Fatal("failed managed import fell back to local database")
		}
	}
	reject("local", "变更")
	reject("node-edge https://old.example", "变更")
	reject("node-other "+hub.URL, "变更")
	reject("", "本节点", "-nginx-node", "*")
	reject("", "--enable", "-nginx-enable")
	if calls.Load() != 0 {
		t.Fatal("unconfirmed destination contacted")
	}
	reject("", "主控", "-nginx-dry-run")
	reject("", "主控")
	if calls.Load() != 2 {
		t.Fatal("expected preflight only")
	}
	if err := fleet.DeleteAgentConfig(dir); err != nil {
		t.Fatal(err)
	}
	reject("node-edge "+hub.URL, "变更")
}
