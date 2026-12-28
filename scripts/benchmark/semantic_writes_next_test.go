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

//go:embed testdata/authoring_next.json
var nextDraftsJSON []byte

// Keep the previous measurement immutable. Reuse its request builder and
// the same three notes on an independent set of drafts with stable IDs.
func TestSemanticWritesNext(t *testing.T) {
	data := bytes.ReplaceAll(nextDraftsJSON, []byte("\r\n"), []byte("\n"))
	const frozen = "eb369b7868cfa0fc112aa2a0c29c49bf4456532e389551567597116ba38184db"
	if fmt.Sprintf("%x", sha256.Sum256(data)) != frozen {
		t.Fatal("new draft checksum mismatch")
	}
	type draft struct{ ID, Kind, Value string }
	var drafts []draft
	if err := json.Unmarshal(data, &drafts); err != nil || len(drafts) != 80 {
		t.Fatal("invalid new draft corpus")
	}
	seen := make(map[string]bool)
	for i, c := range drafts {
		kind := "sql"
		if i >= 40 {
			kind = "template"
		}
		if c.ID != fmt.Sprintf("N%02d", i+1) || c.Kind != kind || seen[c.Value] || strings.TrimSpace(c.Value) == "" {
			t.Fatalf("invalid draft %d", i+1)
		}
		seen[c.Value] = true
	}
	drafts = append(drafts, draft{"neutral", "neutral", "Minutes from the weekly meeting."})
	for _, mode := range []struct {
		name string
		pl   int
	}{{"semantic", 0}, {"dual-pl1", 1}, {"dual-pl2", 2}} {
		t.Run(mode.name, func(t *testing.T) {
			site := model.Site{ID: "authoring", Domains: []string{authoringHost}, Enabled: true, Mode: "protect",
				Engines: model.Engines{Semantic: true, Coraza: mode.pl != 0}}
			p := engine.New()
			defer p.Close()
			policy := model.Policy{Sites: []model.Site{site}, Semantic: model.DefaultSemanticConfig(),
				Coraza: model.CorazaConfig{Enabled: mode.pl != 0, ParanoiaLevel: max(1, mode.pl), AnomalyThreshold: 5}}
			policy.Semantic.Enabled = true
			if err := p.Reload(policy); err != nil || mode.pl > 0 && p.CorazaRuleCount() == 0 {
				t.Fatal("unable to load draft policy", err)
			}
			for _, c := range drafts {
				for _, carrier := range []string{"query", "json", "form", "xml", "multipart"} {
					var uri string
					var body []byte
					for i, note := range []string{"", "draft note", "{{ 26 * 4 }}"} {
						req, want := authoringRequest(t, carrier, c.Value)
						if i == 0 {
							uri, body = req.RequestURI, want
						}
						if note != "" {
							req.Header.Set("X-Note", note)
						}
						method, media, length := req.Method, req.Header.Get("Content-Type"), req.Header.Get("Content-Length")
						v := p.Inspect(site, req, "192.0.2.1")
						if req.Body == nil {
							t.Fatalf("%s/%s lost body", c.ID, carrier)
						}
						got, err := io.ReadAll(req.Body)
						closeErr := req.Body.Close()
						if err != nil || closeErr != nil || !bytes.Equal(got, body) || !bytes.Equal(body, want) ||
							req.ContentLength != int64(len(body)) || req.RequestURI != uri || req.URL.RequestURI() != uri ||
							req.Method != method || req.Host != authoringHost || req.Header.Get("Content-Type") != media ||
							req.Header.Get("Content-Length") != length || req.Header.Get("X-Note") != note {
							t.Fatalf("%s/%s/%d inconsistent replay", c.ID, carrier, i)
						}
						t.Logf("NEXT id=%s mode=%s carrier=%s kind=%s variant=%s action=%s engine=%s ruleID=%s status=%d replay=true",
							c.ID, mode.name, carrier, c.Kind, []string{"plain", "companion", "signal"}[i],
							cmp.Or(v.Action, "allow"), url.QueryEscape(cmp.Or(v.Engine, "-")), url.QueryEscape(cmp.Or(v.RuleID, "-")), v.StatusCode)
					}
				}
			}
		})
	}
}
