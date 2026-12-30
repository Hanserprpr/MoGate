package coraza

import (
	"regexp"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// The conditional operator captures only through the first comparison byte.
// Exclude SQL's other conditional forms and all non-identifier left operands.
var programComparison = regexp.MustCompile(`^if[ \t]?\([A-Za-z_][A-Za-z_0-9]*[ \t]*[<=>]$`)

func programEvidence(id string, rules []types.MatchedRule, v plugintypes.TransactionVariables) (map[string]string, string, string) {
	if id == "" || !orderedDocumentTransaction(rules, "JSON", nil, []int{942230}) {
		return nil, "", ""
	}
	var key, value, capture string
	for _, m := range rules {
		meta := m.Rule()
		if m.TransactionID() != id {
			return nil, "", ""
		}
		switch meta.ID() {
		case 942230:
			d := m.MatchedDatas()[0]
			if meta.Version() != documentCRS || meta.File() != "@owasp_crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf" ||
				meta.Phase() != types.PhaseRequestBody || meta.Severity() != types.RuleSeverityCritical ||
				d.Variable() != variables.Args || d.Data() != m.Data() || !strings.HasPrefix(d.Key(), "json.") {
				return nil, "", ""
			}
			key, value, capture = d.Key(), d.Value(), literalCapture(d)
			if !programComparison.MatchString(capture) || !strings.HasPrefix(d.Data(), "Matched Data: "+capture+" found within ARGS:"+key+": ") {
				return nil, "", ""
			}
		case 949110:
			if meta.Version() != documentCRS || meta.Phase() != types.PhaseRequestBody || !documentScore(m.MatchedDatas(), v, 1, false) {
				return nil, "", ""
			}
		default:
			if !documentControl(m) {
				return nil, "", ""
			}
		}
	}
	for _, category := range []string{"rce_score", "xss_score", "rfi_score", "lfi_score",
		"php_injection_score", "http_violation_score", "session_fixation_score"} {
		if score := v.TX().Get(category); len(score) != 1 || score[0] != "0" {
			return nil, "", ""
		}
	}
	args := documentArguments(v)
	original, ok := args[key]
	// urlDecodeUni maps '+' to a space. Prove that exact projection of
	// the entire operator input, never infer it from a clipped log excerpt.
	if !ok || len(original) > 4096 || strings.Contains(original, "%") || strings.ReplaceAll(original, "+", " ") != value {
		return nil, "", ""
	}
	return args, key, capture
}
