package engine

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"

	"mogate/internal/model"
)

// Offline only. Carry both the key and value of each single-parameter
// positive CRS case into JSON. A name can be the entire SQL signal.
// These derivatives are regression cases, not an independent corpus.
func TestProgramSQLCompanions(t *testing.T) {
	dir := os.Getenv("MOGATE_CRS_SQL_DIR")
	if dir == "" {
		t.Skip("set MOGATE_CRS_SQL_DIR to the pinned CRS SQL test directory")
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatal("missing CRS SQL corpus", err)
	}
	site := model.Site{ID: "offline", Mode: "protect", Engines: model.Engines{Coraza: true, Semantic: true}}
	p := New()
	defer p.Close()
	if err := p.Reload(model.Policy{Sites: []model.Site{site}, Semantic: model.DefaultSemanticConfig(), Coraza: model.CorazaConfig{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5}}); err != nil {
		t.Fatal(err)
	}
	blocked := func(name, value string) bool {
		raw, err := json.Marshal(map[string]any{"draft": "int absVal(int n) { if(n<0){return -n;} return n; }", "entry": []string{name, value}})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", "/samples/save", strings.NewReader(string(raw)))
		r.Header.Set("Content-Length", strconv.Itoa(len(raw)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("User-Agent", "Mozilla/5.0")
		r.Header.Set("Accept", "application/json")
		verdict := p.Inspect(site, r, "192.0.2.7")
		r.Body.Close()
		return verdict.Action == "block"
	}
	if blocked("name", "ordinary") {
		t.Fatal("clean control must actually reach successful review")
	}
	var count int
	for _, path := range files {
		var suite struct {
			Rule  int `yaml:"rule_id"`
			Tests []struct {
				ID     int `yaml:"test_id"`
				Stages []struct {
					Input  struct{ URI, Data string }
					Output struct {
						Log struct {
							Want []int `yaml:"expect_ids"`
						}
					}
				}
			}
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := yaml.Unmarshal(b, &suite); err != nil {
			t.Fatal(err)
		}
		for _, tc := range suite.Tests {
			for i, st := range tc.Stages {
				if len(st.Output.Log.Want) == 0 {
					continue
				}
				q := st.Input.Data
				if q == "" {
					_, q, _ = strings.Cut(st.Input.URI, "?")
				}
				values, err := url.ParseQuery(q)
				if err != nil || len(values) != 1 {
					continue
				}
				for name, vs := range values {
					if len(vs) != 1 || name == "" && vs[0] == "" {
						continue
					}
					count++
					if !blocked(name, vs[0]) {
						t.Errorf("unblocked companion %d-%d stage %d", suite.Rule, tc.ID, i+1)
					}
				}
			}
		}
	}
	if count == 0 {
		t.Fatal("no applicable fixtures")
	}
	t.Logf("checked %d single-parameter companions", count)
}
