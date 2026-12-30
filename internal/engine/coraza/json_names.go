package coraza

import (
	"strings"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
	"github.com/corazawaf/libinjection-go"
)

// Reconcile every scoring match, including repeated views before and after
// removeNulls. A field value or an unrelated contributor disqualifies review.
func projectedNames(id string, rules []types.MatchedRule, v plugintypes.TransactionVariables) map[string]string {
	if id == "" || len(rules) == 0 {
		return nil
	}
	count := 0
	for i, m := range rules {
		rule := m.Rule()
		if m.TransactionID() != id {
			return nil
		}
		if i == len(rules)-1 {
			if count == 0 || rule.ID() != 949110 || rule.Version() != documentCRS || rule.Phase() != types.PhaseRequestBody ||
				!documentScore(m.MatchedDatas(), v, count, false) {
				return nil
			}
			return documentArguments(v)
		}
		if documentControl(m) {
			continue
		}
		if rule.ID() != 942100 || count != 0 || rule.Phase() != types.PhaseRequestBody ||
			rule.File() != "@owasp_crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf" ||
			rule.Version() != documentCRS || rule.Severity() != types.RuleSeverityCritical {
			return nil
		}
		count = len(m.MatchedDatas())
		if count == 0 || count > 32 {
			return nil
		}
		seen := map[string]bool{}
		for _, d := range m.MatchedDatas() {
			if d.Variable() != variables.ArgsNames || d.ChainLevel() != 0 || !projectedComment(d) {
				return nil
			}
			args := v.ArgsPost().FindString(d.Key())
			if len(args) != 1 || args[0].Key() != d.Key() {
				return nil
			}
			pair := d.Key() + "\x00" + d.Value()
			if seen[pair] {
				return nil
			}
			seen[pair] = true
		}
	}
	return nil
}

// Require the exact low-byte projection of the original name, optionally
// followed by removeNulls. Only a manufactured comment opener is explained.
func projectedComment(d types.MatchData) bool {
	raw := d.Key()
	if !strings.HasPrefix(raw, "json.") || len(raw) > 512 || !utf8.ValidString(raw) || len(d.Value()) >= len(raw) ||
		strings.Contains(raw, "/*") {
		return false
	}
	var low strings.Builder
	for _, r := range raw {
		if r > 0xffff || r < ' ' || r == '%' || r == '+' {
			return false
		}
		low.WriteByte(byte(r))
	}
	projection := low.String()
	if !strings.Contains(projection, "/*") || d.Value() != projection && d.Value() != strings.ReplaceAll(projection, "\x00", "") {
		return false
	}
	if hit, _ := libinjection.IsSQLi(raw); hit {
		return false
	}
	hit, fp := libinjection.IsSQLi(d.Value())
	return hit && fp == "nc" && d.Data() == "Matched Data: "+fp+" found within ARGS_NAMES:"+raw+": "+d.Value()
}

func documentArguments(v plugintypes.TransactionVariables) map[string]string {
	args := v.ArgsPost().FindAll()
	if len(args) == 0 || len(args) > 128 {
		return nil
	}
	names := make(map[string]string, len(args))
	for _, arg := range args {
		if _, duplicate := names[arg.Key()]; duplicate {
			return nil
		}
		names[arg.Key()] = arg.Value()
	}
	return names
}
