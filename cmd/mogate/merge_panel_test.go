package main

import (
	"database/sql"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"mogate/internal/config"
	"mogate/internal/engine"
	"mogate/internal/model"
	"mogate/internal/storage"
)

func samplePanel(t *testing.T, redirect bool) (model.Site, model.Site) {
	t.Helper()
	dir := t.TempDir()
	if _, err := adminCertificate(config.Config{DataDir: dir, AdminTLSSelfSigned: true}); err != nil {
		t.Fatal(err)
	}
	cert, _ := os.ReadFile(filepath.Join(dir, "admin-tls", "cert.pem"))
	key, _ := os.ReadFile(filepath.Join(dir, "admin-tls", "key.pem"))
	b := model.Site{ID: "site-secure", NodeID: "node-1", Name: "panel", Domains: []string{"panel.local"}, ListenPort: 443, ListenAddresses: []string{"0.0.0.0"}, Mode: "protect", Enabled: true, TLSEnabled: true, HTTP3Enabled: true, CertPEM: string(cert), KeyPEM: string(key), Web: &model.WebConfig{BaotaCompat: true, HTTP2: true}}
	b.Routes = append(engine.PanelRules(), model.PathRoute{Path: "/.well-known", Root: dir}, model.PathRoute{Path: "/", Priority: true, Upstreams: []model.Upstream{{URL: "http://127.0.0.1:8088"}}, Policy: &model.HTTPPolicy{RequestHeaders: []model.HeaderRule{{Name: "X-Test", Value: "ok"}}}})
	a := b
	model.NormalizeSite(&a)
	a.ID = "site-plain"
	a.ListenPort = 80
	a.ListenAddresses = []string{"0.0.0.0", "::"}
	a.TLSEnabled = false
	a.HTTP3Enabled = false
	a.Web.HTTP2 = false
	a.KeyPEM = ""
	a.CertPEM = ""
	if redirect {
		a.Web.BaotaRedirectFirst = true
		a.Routes[3].Path = "/.well-known/"
		a.Routes[4] = model.PathRoute{Path: "/", Priority: true, Redirect: &model.Redirect{Code: 301, Location: "https://$host$request_uri"}}
	}
	return a, b
}
func TestMergePanel(t *testing.T) {
	for _, redirect := range []bool{false, true} {
		a, b := samplePanel(t, redirect)
		s, err := mergePair(a, b)
		if err != nil || s.ID != b.ID || len(s.Routes) != 1 || !s.Web.PanelGuard || !s.HasPanelHTTP() || s.Web.PanelHTTP.RedirectRoot != redirect || len(s.Upstreams) != 1 {
			t.Fatalf("merge %v: %v", redirect, err)
		}
		var set model.ListenerSet
		set.Add(s)
		if set.Conflict(a) == "" || set.Conflict(b) == "" {
			t.Fatal("missing conflict")
		}
		a.NodeID = "node-2"
		if set.Conflict(a) != "" {
			t.Fatal("changed another node")
		}
		a.NodeID = b.NodeID
		a.Routes[0].Status = 404
		if _, err = mergePair(a, b); err == nil {
			t.Fatal("removed modified guard")
		}
		a.Routes[0].Status = 403
		a.Web.Proxy.ReadTimeoutSec = 120
		if _, err = mergePair(a, b); err == nil {
			t.Fatal("lost HTTP policy")
		}
	}
}
func TestMergePanelEmptyUpstreams(t *testing.T) {
	for _, redirect := range []bool{true, false} {
		a, b := samplePanel(t, redirect)
		a.Upstreams = []model.Upstream{}
		if _, err := mergePair(a, b); err != nil {
			t.Fatalf("explicit empty upstream list (redirect=%v): %v", redirect, err)
		}
		a.Upstreams = []model.Upstream{{URL: "http://127.0.0.1:9999"}}
		if _, err := mergePair(a, b); err == nil {
			t.Fatal("lost HTTP-only upstream")
		}
	}
}

func TestMergePanelTransaction(t *testing.T) {
	a, b := samplePanel(t, true)
	a.Upstreams, b.Upstreams = []model.Upstream{}, []model.Upstream{}
	dir := t.TempDir()
	s, err := storage.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, site := range []model.Site{a, b, {ID: "other", Name: "other", ListenPort: 9999}} {
		if err = s.SaveSite(site); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(dir, "mogate.db")
	db, err := sql.Open("sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	must := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	must("update fleet_state set policy_revision=17")
	must(`insert into fleet_nodes(id,name,group_name,token_hash,status,version,engine_version,ip,os_arch,applied_revision,created_at) values ('node-1','one','','fake','online',?,'','','',17,1)`, model.Version)
	raw := func(id string) string {
		var v string
		if err := db.QueryRow("select data from sites where id=?", id).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	before, other := raw(b.ID), raw("other")
	args := []string{"--db", file, "--node", "node-1", "--revision", "17", "panel.local"}
	if err = mergePanel(args, io.Discard); err != nil || before != raw(b.ID) {
		t.Fatal("preview", err)
	}
	backup := filepath.Join(dir, "old.json")
	apply := append([]string{"--apply-backup", backup}, args...)
	must(`insert into custom_rules values('edge','{"excluded_bindings":[{"site_id":"site-secure","domain":"panel.local"}]}')`)
	if err = mergePanel(apply, io.Discard); err == nil || raw(b.ID) != before {
		t.Fatal("asymmetric scope accepted")
	}
	must(`update custom_rules set data='{"excluded_bindings":[{"site_id":"site-secure","domain":"panel.local"},{"site_id":"site-plain","domain":"panel.local"}]}' where id='edge'`)
	if err = mergePanel(apply, io.Discard); err != nil {
		t.Fatal(err)
	}
	var data map[string]map[string]string
	saved, err := os.ReadFile(backup)
	if err != nil || json.Unmarshal(saved, &data) != nil || data["sites"][b.ID] != before || raw("other") != other {
		t.Fatal("backup/scope mismatch")
	}
	var count int
	if err = db.QueryRow("select count(*) from sites where id=?", a.ID).Scan(&count); err != nil || count != 0 {
		t.Fatal("duplicate listener")
	}
	if err = db.QueryRow("select json_array_length(data,'$.excluded_bindings') from custom_rules where id='edge'").Scan(&count); err != nil || count != 1 {
		t.Fatal("scope mismatch")
	}
	if rev, _ := s.PolicyRevision(); rev != 18 {
		t.Fatal("revision", rev)
	}
	if mergePanel(apply, io.Discard) == nil {
		t.Fatal("stale revision accepted")
	}
}
