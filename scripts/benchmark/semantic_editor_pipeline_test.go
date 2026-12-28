//go:build cvecheck

package main

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"mogate/internal/engine"
	"mogate/internal/model"
	"mogate/internal/storage"
)

// Use the same cases and bindings as TestSemanticEditorEvaluation. Inspect
// returns the first decisive verdict, not independent votes by both engines.
// No listener or upstream is used, including for requests with no finding.
func TestSemanticEditorPipeline(t *testing.T) {
	db, err := storage.OpenWithOptions(t.TempDir(), storage.InitOptions{AdminPassword: rand.Text()})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	base, err := db.Site("site-1")
	if err != nil {
		t.Fatal(err)
	}
	var policy model.Policy
	if policy.Groups, err = db.Groups(); err != nil {
		t.Fatal(err)
	}
	if policy.Patches, err = db.Patches(); err != nil {
		t.Fatal(err)
	}
	if policy.Presets, err = db.Presets(); err != nil {
		t.Fatal(err)
	}
	if policy.CCRules, err = db.CCRules(); err != nil {
		t.Fatal(err)
	}
	for key, dst := range map[string]any{"semantic": &policy.Semantic, "coraza": &policy.Coraza, "cc": &policy.CC, "geo": &policy.Geo} {
		if err := db.Engine(key, dst); err != nil {
			t.Fatal(err)
		}
	}
	if policy.Semantic != model.DefaultSemanticConfig() || !policy.Coraza.Enabled || policy.Coraza.ParanoiaLevel != 1 ||
		!base.Engines.Semantic || !base.Engines.Coraza || base.CRSOverride.Enabled || base.Mode != "protect" {
		t.Fatal("unexpected default policy")
	}
	const host = "editor-eval.test"
	for _, level := range []int{1, 2} {
		for _, mode := range []string{"plain", "bound"} {
			site := base
			if mode == "bound" {
				// The frozen JSON selects standalone semantic mode. Restore
				// the seeded dual-engine flags; old models ignore bindings.
				if err := json.Unmarshal([]byte(editorEvalBindings), &site); err != nil {
					t.Fatal(err)
				}
				site.Engines = base.Engines
			}
			site.ID, site.Name, site.Domains = fmt.Sprintf("pl%d-%s", level, mode), mode, []string{host}
			if level == 2 {
				site.CRSOverride.Enabled = true
				site.CRSOverride.ParanoiaLevel = level
			}
			policy.Sites = append(policy.Sites, site)
		}
	}
	pipe := engine.New()
	defer pipe.Close()
	if err := pipe.Reload(policy); err != nil {
		t.Fatal(err)
	}
	if pipe.CorazaRuleCount() == 0 {
		t.Fatal("CRS did not load")
	}
	t.Logf("editor_pipeline_config rules=%d groups=%d patches=%d CRS=%+v semantic=%+v",
		pipe.CorazaRuleCount(), len(policy.Groups), len(policy.Patches), policy.Coraza, policy.Semantic)
	groups := editorEvalCases(t)
	for _, site := range policy.Sites {
		level := policy.Coraza.ParanoiaLevel
		if site.CRSOverride.Enabled {
			level = site.CRSOverride.ParanoiaLevel
		}
		total := 0
		for _, group := range groups {
			sem, crs, badRequest, passed := 0, 0, 0, 0
			for _, tc := range group.cases {
				total++
				// Isolate client counters and model the headers used by the
				// HTTP benchmark, including the transport's content length.
				ip := fmt.Sprintf("192.0.2.%d", total)
				req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
				req.Host, req.RemoteAddr = host, ip+":42000"
				req.Header.Set("Accept", "*/*")
				req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 Version/17.6 Safari/605.1.15")
				if tc.media != "" {
					req.Header.Set("Content-Type", tc.media)
				}
				if tc.body == "" {
					req.Body = http.NoBody
				} else {
					req.Header.Set("Content-Length", strconv.Itoa(len(tc.body)))
				}
				v := pipe.Inspect(site, req, ip)
				got, err := io.ReadAll(req.Body)
				req.Body.Close()
				if err != nil || string(got) != tc.body || req.URL.RequestURI() != tc.path {
					t.Fatalf("%s %s/%s: request changed during inspection, err %v", site.ID, group.name, tc.id, err)
				}
				switch {
				case v.Action == "" || v.Action == "allow":
					passed++
					continue
				case v.Action != "block" || v.RuleID == "" || (v.Engine != "semantic" && v.Engine != "coraza"):
					t.Fatalf("%s %s/%s: unexpected action=%q engine=%q rule=%q", site.ID, group.name, tc.id, v.Action, v.Engine, v.RuleID)
				case v.StatusCode == http.StatusBadRequest:
					badRequest++
				case v.StatusCode != http.StatusForbidden:
					t.Fatalf("%s %s/%s: unexpected status=%d rule=%s", site.ID, group.name, tc.id, v.StatusCode, v.RuleID)
				case v.Engine == "semantic":
					sem++
				default:
					crs++
				}
				t.Logf("editor_pipeline_case pl=%d mode=%s case=%s/%s status=%d engine=%s rule=%s",
					level, site.Name, group.name, tc.id, v.StatusCode, v.Engine, v.RuleID)
			}
			// HTTP 400 affects availability but is never a positive signal.
			metric, count := "signals", sem+crs
			if group.benign {
				metric, count = "false_blocks", count+badRequest
			}
			t.Logf("editor_pipeline_eval pl=%d mode=%s group=%s %s=%d/%d sem403=%d crs403=%d http400=%d passed=%d",
				level, site.Name, group.name, metric, count, len(group.cases), sem, crs, badRequest, passed)
		}
		if total != 80 {
			t.Fatalf("%s: expected 80 frozen requests, got %d", site.ID, total)
		}
	}
}
