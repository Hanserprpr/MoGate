package coraza

import (
	"slices"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

func TestProgramEvidence(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	tx := a.current.Load().rules.waf.NewTransaction()
	defer tx.Close()
	const src = "int count(int n) {int k = 0; for(int i=0;i<n;i++){if(i>2){k++;}} return k;}"
	raw := `{"work":["` + src + `"],"version":1}`
	r := documentRequest("application/json", raw)
	tx.ProcessConnection(client, 12345, "192.0.2.1", 443)
	tx.ProcessURI(r.RequestURI, r.Method, r.Proto)
	tx.SetServerName(r.Host)
	tx.AddRequestHeader("Host", r.Host)
	for k := range r.Header {
		tx.AddRequestHeader(k, r.Header.Get(k))
	}
	if tx.ProcessRequestHeaders() != nil {
		t.Fatal("header interruption")
	}
	if in, n, err := tx.WriteRequestBody([]byte(raw)); err != nil || in != nil || n != len(raw) {
		t.Fatal("partial body", err)
	}
	if in, err := tx.ProcessRequestBody(); err != nil || in == nil || in.RuleID != 949110 {
		t.Fatal("expected score denial", err)
	}
	v := tx.(interface {
		Variables() plugintypes.TransactionVariables
	}).Variables()
	rules := tx.MatchedRules()
	valid := func(list []types.MatchedRule) bool {
		args, key, capture := programEvidence(tx.ID(), list, v)
		return args != nil && key == "json.work.0" && args[key] == src && args["json.work"] == "1" && capture == "if(i>"
	}
	if !valid(rules) {
		t.Fatal("missing program evidence")
	}
	for i, m := range rules {
		if valid(slices.Delete(slices.Clone(rules), i, i+1)) || valid(slices.Insert(slices.Clone(rules), i, m)) {
			t.Fatalf("accepted missing/duplicate %d", m.Rule().ID())
		}
		if m.Rule().ID() != 942230 {
			continue
		}
		data := m.MatchedDatas()[0]
		for _, change := range []func(*payloadData){
			func(d *payloadData) { d.source = variables.RequestCookies },
			func(d *payloadData) { d.source = variables.ArgsNames },
			func(d *payloadData) { d.key = "json.other" },
			func(d *payloadData) { d.value += " " },
			func(d *payloadData) { d.capture = "" },
		} {
			d := payloadData{MatchData: data, key: data.Key(), source: data.Variable(), value: data.Value(), capture: data.Data()}
			change(&d)
			bad := slices.Clone(rules)
			bad[i] = payloadRule{MatchedRule: m, matches: []types.MatchData{d}}
			if args, _, _ := programEvidence(tx.ID(), bad, v); args != nil {
				t.Fatal("accepted altered evidence")
			}
		}
	}
	for _, key := range []string{"rce_score", "sql_injection_score", "inbound_anomaly_score_pl2", "blocking_inbound_anomaly_score", "critical_anomaly_score", "inbound_anomaly_score_threshold"} {
		old := slices.Clone(v.TX().Get(key))
		v.TX().Set(key, []string{"7"})
		if valid(rules) {
			t.Errorf("accepted altered %s", key)
		}
		v.TX().Set(key, old)
	}
}
