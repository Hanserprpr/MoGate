//go:build cvecheck

package main

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
	"testing"

	"mogate/internal/engine"
	"mogate/internal/model"
)

//go:embed testdata/authoring_writes.json
var authoringWritesJSON []byte

type authoringWrite struct {
	Kind  string `json:"kind"`
	Style string `json:"style"`
	Value string `json:"value"`
}

func authoringWriteCases(t *testing.T) []authoringWrite {
	t.Helper()
	// Normalize checkout line endings only. Escaped newlines inside JSON
	// strings remain part of the original draft.
	data := bytes.ReplaceAll(authoringWritesJSON, []byte("\r\n"), []byte("\n"))
	const frozen = "ab7e191875c507ea64332a3d8fcf60245724444f8f8a705c89ffd2dff859340f"
	if fmt.Sprintf("%x", sha256.Sum256(data)) != frozen {
		t.Fatal("authoring writes fixture checksum mismatch")
	}
	var cases []authoringWrite
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal("invalid authoring writes JSON")
	}
	counts := make(map[string]int)
	for i, c := range cases {
		if (c.Kind != "sql" && c.Kind != "template") || strings.TrimSpace(c.Style) == "" || strings.TrimSpace(c.Value) == "" {
			t.Fatalf("invalid authoring write at row %d", i+1)
		}
		counts[c.Kind]++
	}
	if counts["sql"] != 30 || counts["template"] != 30 {
		t.Fatal("expected 30 drafts of each kind")
	}
	return cases
}

// TestSemanticWrites inspects inert editor text in memory. Keep the entire URI
// and body fixed across variants, including the single XML content element.
// A dual-mode decision reports only the first effective verdict.
func TestSemanticWrites(t *testing.T) {
	cases := authoringWriteCases(t)
	carriers := [...]string{"query", "json", "form", "xml", "multipart"}
	const header = "X-Note"
	variants := []struct{ name, note string }{
		{"plain", ""},
		{"companion", "draft note"},
		{"signal", "{{ 26 * 4 }}"},
	}
	for _, mode := range []struct {
		name string
		dual bool
		pl   int
	}{{"semantic", false, 1}, {"dual-pl1", true, 1}, {"dual-pl2", true, 2}} {
		t.Run(mode.name, func(t *testing.T) {
			site := model.Site{
				ID: "authoring", Domains: []string{authoringHost}, Enabled: true, Mode: "protect",
				Engines: model.Engines{Semantic: true, Coraza: mode.dual},
			}
			policy := model.Policy{
				Sites:    []model.Site{site},
				Semantic: model.DefaultSemanticConfig(),
				Coraza:   model.CorazaConfig{Enabled: mode.dual, ParanoiaLevel: mode.pl, AnomalyThreshold: 5},
			}
			policy.Semantic.Enabled = true
			p := engine.New()
			defer p.Close()
			if err := p.Reload(policy); err != nil {
				t.Fatalf("load policy: %v", err)
			}
			if mode.dual && p.CorazaRuleCount() == 0 {
				t.Fatal("dual mode loaded no CRS rules")
			}

			inspect := func(label, id, carrier string, c authoringWrite) {
				t.Helper()
				group := variants
				if label == "WRITE_PROBE" {
					group = variants[1:]
				}
				var uri string
				var body []byte
				for i, variant := range group {
					req, want := authoringRequest(t, carrier, c.Value)
					if i == 0 {
						uri, body = req.RequestURI, want
					}
					length := int64(len(body))
					if req.RequestURI != uri || req.URL.RequestURI() != uri || !bytes.Equal(want, body) || req.ContentLength != length {
						t.Fatalf("id=%s carrier=%s variant=%s inconsistent fixture", id, carrier, variant.name)
					}
					if variant.note != "" {
						req.Header.Set(header, variant.note)
					}
					method, media, size := req.Method, req.Header.Get("Content-Type"), req.Header.Get("Content-Length")
					v := p.Inspect(site, req, "192.0.2.1")
					replay := req.Body != nil && req.Method == method && req.Host == authoringHost && req.RequestURI == uri &&
						req.URL != nil && req.URL.RequestURI() == uri && req.ContentLength == length &&
						req.Header.Get("Content-Type") == media && req.Header.Get("Content-Length") == size && req.Header.Get(header) == variant.note
					if req.Body != nil {
						got, err := io.ReadAll(req.Body)
						closeErr := req.Body.Close()
						replay = replay && err == nil && closeErr == nil && bytes.Equal(got, body)
					}
					t.Logf("%s id=%s mode=%s carrier=%s kind=%s style=%s variant=%s action=%s engine=%s ruleID=%s status=%d replay=%t",
						label, id, mode.name, carrier, c.Kind, url.QueryEscape(c.Style), variant.name, cmp.Or(v.Action, "allow"),
						url.QueryEscape(cmp.Or(v.Engine, "-")), url.QueryEscape(cmp.Or(v.RuleID, "-")), v.StatusCode, replay)
					if !replay {
						t.Errorf("id=%s carrier=%s variant=%s request replay mismatch", id, carrier, variant.name)
					}
				}
			}
			// Report header sensitivity on neutral text separately. A block on
			// both sides of any pair cannot establish independent detection.
			for _, carrier := range carriers {
				inspect("WRITE_PROBE", "neutral", carrier, authoringWrite{"neutral", "probe", "Minutes from the weekly meeting."})
			}
			for i, c := range cases {
				id := fmt.Sprintf("W%02d", i+1)
				for _, carrier := range carriers {
					inspect("WRITE", id, carrier, c)
				}
			}
		})
	}
}
