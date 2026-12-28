package coraza

import (
	"regexp"
	"strings"

	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// Only the complete default PL1 transaction can support display review.
// Require every group's level guards, both adjacent detections and every
// score reset and addition before the final denial. An excluded group or
// another contribution, even a silent one, changes this sequence.
func displayTransaction(rules []types.MatchedRule, processor string) bool {
	take := func(ids ...int) bool {
		for _, id := range ids {
			if len(rules) == 0 || rules[0].Rule().ID() != id || len(rules[0].MatchedDatas()) != 1 ||
				rules[0].MatchedDatas()[0].ChainLevel() != 0 {
				return false
			}
			rules = rules[1:]
		}
		return true
	}
	switch processor {
	case "JSON":
		if !take(200001) {
			return false
		}
	case "XML":
		if !take(200000) {
			return false
		}
	case "URLENCODED", "MULTIPART":
	default:
		return false
	}
	if !take(documentSetup...) ||
		!take(911013, 913013, 920013, 921013, 930013, 931013, 932013, 933013, 934013,
			941010, 941013, 942013, 943013, 944013, 949052, 949152, 949013) {
		return false
	}
	if !take(911014, 913014) || processor == "JSON" && !take(920539) || !take(920014, 921014) ||
		processor == "MULTIPART" && !take(922140) ||
		!take(930014, 931014, 932235, 932260, 932014, 933014, 934014, 941014, 942014, 943014, 944014) ||
		len(rules) != 5 {
		return false
	}
	for _, m := range rules {
		r := m.Rule()
		if r.File() != "@owasp_crs/REQUEST-949-BLOCKING-EVALUATION.conf" ||
			r.Severity() != types.RuleSeverityUnset || m.Data() != "" {
			return false
		}
	}
	return take(949059, 949159, 949060, 949160, 949110)
}

// Both operators use t:none and capture the opening braces, spacing,
// formatter and first argument separator. Reconstruct the two complete
// metadata strings from one unique occurrence in the original value.
// The semantic verifier owns the format, arguments and surrounding prose.
var displayHead = regexp.MustCompile(`\{\{[ \t]*printf[ \t]`)

func displayCapture(m types.MatchedRule, data types.MatchData) bool {
	value := data.Value()
	if len(value) > 4096 || m.Message() == "" || m.Data() == "" || m.Data() != data.Data() {
		return false
	}
	head := displayHead.FindAllString(value, 2)
	if len(head) != 1 {
		return false
	}
	source := "ARGS:"
	if data.Variable() == variables.XML {
		source = "XML:"
	}
	rest, ok := strings.CutPrefix(m.Data(), "Matched Data: "+head[0]+" found within "+source+data.Key()+": ")
	return ok && rest == value
}
