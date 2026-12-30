package coraza

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	waf "github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/goccy/go-yaml"

	"mogate/internal/model"
)

// A CRS expect_ids assertion describes a rule match, not an HTTP denial.
// Snapshot each transaction before Close returns its data to the pool. Keep
// the original and normalized targets separate; never sum across transactions.
type scoreTrace struct {
	ids              []int
	phase            types.RulePhase
	score, threshold string
}

type tracingWAF struct {
	waf.WAF
	traces []scoreTrace
}

type tracingTransaction struct {
	types.Transaction
	owner *tracingWAF
}

func (w *tracingWAF) NewTransaction() types.Transaction {
	return &tracingTransaction{w.WAF.NewTransaction(), w}
}

func (tx *tracingTransaction) Close() error {
	view := tx.Transaction.(interface {
		LastPhase() types.RulePhase
		Variables() plugintypes.TransactionVariables
	})
	v := view.Variables().TX()
	trace := scoreTrace{
		phase:     view.LastPhase(),
		score:     strings.Join(v.Get("blocking_inbound_anomaly_score"), ","),
		threshold: strings.Join(v.Get("inbound_anomaly_score_threshold"), ","),
	}
	for _, m := range tx.MatchedRules() {
		trace.ids = append(trace.ids, m.Rule().ID())
	}
	tx.owner.traces = append(tx.owner.traces, trace)
	return tx.Transaction.Close()
}

// Only the test adapter gets a wrapper. Compiled policies are shared between
// adapters, so instrument a private copy and retain the original for cleanup.
func scoringAdapter(t *testing.T, level, threshold int) (*Adapter, *tracingWAF) {
	t.Helper()
	var a Adapter
	load(t, &a, model.CorazaConfig{Enabled: true, ParanoiaLevel: level, AnomalyThreshold: threshold})
	original := a.current.Load().rules
	local := *original
	w := &tracingWAF{WAF: original.waf}
	local.waf = w
	a.current.Store(&state{rules: &local})
	t.Cleanup(func() { runtime.KeepAlive(original) })
	return &a, w
}

func TestCRSMatchAndEnforcement(t *testing.T) {
	for _, threshold := range []int{5, 3} {
		a, w := scoringAdapter(t, 4, threshold)
		for _, tc := range []struct {
			name, cookie, body string
			expected           []int
			score              int
		}{
			{"plain", "test=books", "", nil, 0},
			{"cookie", "test=!@#", "", []int{942421}, 3},
			{"form", "", "var=foo....", []int{942460}, 3},
			{"combined", "test=!@#", "var=foo....", []int{942421, 942460}, 6},
		} {
			in := crsInput{Method: "GET", URI: "/get", Headers: map[string]string{
				"User-Agent": "Mozilla/5.0", "Accept": "*/*", "Host": "localhost",
			}}
			if tc.body != "" {
				in.Method, in.URI, in.Data = "POST", "/post", tc.body
			}
			if tc.cookie != "" {
				in.Headers["Cookie"] = tc.cookie
			}
			r := in.request()
			w.traces = nil
			got := a.Detect(site, r, client, nil)
			if len(w.traces) != 1 {
				t.Fatal("expected one transaction")
			}
			trace := w.traces[0]
			t.Logf("%s score=%s threshold=%s action=%q status=%d", tc.name, trace.score, trace.threshold, got.Action, got.StatusCode)
			for _, id := range tc.expected {
				if !slices.Contains(trace.ids, id) {
					t.Errorf("%s missing rule %d", tc.name, id)
				}
			}
			if trace.score != strconv.Itoa(tc.score) || trace.threshold != strconv.Itoa(threshold) {
				t.Errorf("%s unexpected scoring: %s/%s", tc.name, trace.score, trace.threshold)
			}
			block := tc.score >= threshold
			if block && (got.Action != "block" || got.StatusCode != http.StatusForbidden) || !block && got.Action != "" {
				t.Errorf("%s score %d threshold %d action=%q", tc.name, tc.score, threshold, got.Action)
			}
		}
	}
}

type crsInput struct {
	Method, URI, Data string
	Headers           map[string]string
}

func (in crsInput) request() *http.Request {
	r := httptest.NewRequest(in.Method, in.URI, strings.NewReader(in.Data))
	if in.Data != "" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Content-Length", strconv.Itoa(len(in.Data)))
	}
	for k, v := range in.Headers {
		if strings.EqualFold(k, "Host") {
			r.Host = v
		} else {
			r.Header.Set(k, v)
		}
	}
	return r
}

type crsSuite struct {
	Rule  int `yaml:"rule_id"`
	Tests []struct {
		ID     int `yaml:"test_id"`
		Stages []struct {
			Input  crsInput
			Output struct {
				Log struct {
					Want   []int `yaml:"expect_ids"`
					Reject []int `yaml:"no_expect_ids"`
				}
			}
		}
	}
}

// Offline only. The upstream SQL suite asserts one ID per stage. A different
// rule can deny the same request, even on a negative assertion. Keep early
// denials separate when the transaction never reached request-body scoring.
func TestCRSScoreCorpus(t *testing.T) {
	dir := os.Getenv("MOGATE_CRS_SQL_DIR")
	if dir == "" {
		t.Skip("set MOGATE_CRS_SQL_DIR to the pinned CRS SQL fixture directory")
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no CRS fixtures in %s: %v", dir, err)
	}
	const threshold = 5
	a, w := scoringAdapter(t, 4, threshold)
	var positive, matched, blocked, early, negative, unexpected, negativeBlocks int
	for _, path := range files {
		contents, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var suite crsSuite
		if err := yaml.Unmarshal(contents, &suite); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if len(suite.Tests) == 0 {
			t.Fatalf("empty suite %s", path)
		}
		for _, tc := range suite.Tests {
			if len(tc.Stages) == 0 {
				t.Fatalf("%d-%d: missing stages", suite.Rule, tc.ID)
			}
			for i, stage := range tc.Stages {
				log := stage.Output.Log
				if len(log.Want)+len(log.Reject) != 1 {
					t.Fatalf("unsupported expectations %d-%d", suite.Rule, tc.ID)
				}
				want := len(log.Want) == 1
				id := append(log.Want, log.Reject...)[0]
				w.traces = nil
				got := a.Detect(site, stage.Input.request(), client, nil)
				if len(w.traces) == 0 {
					t.Fatalf("%d-%d: missing transaction", suite.Rule, tc.ID)
				}
				found := slices.ContainsFunc(w.traces, func(tr scoreTrace) bool { return slices.Contains(tr.ids, id) })
				last := w.traces[len(w.traces)-1]
				denied := got.Action == "block"
				if want {
					positive++
					if found {
						matched++
					}
					if denied {
						blocked++
					}
				} else {
					negative++
					if found {
						unexpected++
					}
					if denied {
						negativeBlocks++
					}
				}
				if !found && denied && last.phase < types.PhaseRequestBody {
					early++
					t.Logf("%d-%d stage %d: incomplete, denied before body evaluation by %s", suite.Rule, tc.ID, i+1, got.RuleID)
					continue
				}
				if found != want {
					t.Errorf("%d-%d stage %d: rule %d matched=%t want=%t action=%q", suite.Rule, tc.ID, i+1, id, found, want, got.Action)
				}
				if !denied {
					for _, tr := range w.traces {
						score, err := strconv.Atoi(tr.score)
						if err != nil || tr.threshold != strconv.Itoa(threshold) || score >= threshold || tr.phase < types.PhaseRequestBody {
							t.Errorf("%d-%d: unexpected allow, phase=%d score=%s threshold=%s", suite.Rule, tc.ID, tr.phase, tr.score, tr.threshold)
						}
						if want && slices.Contains(tr.ids, id) {
							t.Logf("%d-%d matched=%d score=%s threshold=%s allowed", suite.Rule, tc.ID, id, tr.score, tr.threshold)
						}
					}
				}
			}
		}
	}
	t.Logf("positive=%d matched=%d blocked=%d negative=%d unexpected=%d blocksOnNegative=%d incomplete=%d", positive, matched, blocked, negative, unexpected, negativeBlocks, early)
}
