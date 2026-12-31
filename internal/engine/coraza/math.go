package coraza

import (
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// Prove a single body value caused the entire denial. The rule reports
// only the first occurrence, so the verifier must parse the complete field.
func mathEvidence(id string, rules []types.MatchedRule, v plugintypes.TransactionVariables) (map[string]string, string) {
	if id == "" || !orderedDocumentTransaction(rules, "JSON", []int{932130}, nil) {
		return nil, ""
	}
	var key, value string
	for _, m := range rules {
		meta := m.Rule()
		if m.TransactionID() != id {
			return nil, ""
		}
		switch meta.ID() {
		case 932130:
			d := m.MatchedDatas()[0]
			capture := literalCapture(d)
			// Coraza 3.9 caps logdata at 280 bytes. Bind the full operator
			// value below even when the capture lies outside this excerpt.
			const maxLog = 280
			log := "Matched Data: " + capture + " found within ARGS:" + d.Key() + ": " + d.Value()
			if meta.Version() != documentCRS || meta.File() != "@owasp_crs/REQUEST-932-APPLICATION-ATTACK-RCE.conf" ||
				meta.Phase() != types.PhaseRequestBody || meta.Severity() != types.RuleSeverityCritical ||
				d.Variable() != variables.Args || !strings.HasPrefix(d.Key(), "json.") || d.Data() != m.Data() ||
				!strings.HasPrefix(capture, "$(") || !strings.HasSuffix(capture, ")") ||
				d.Data() != log[:min(len(log), maxLog)] {
				return nil, ""
			}
			key, value = d.Key(), d.Value()
		case 949110:
			if meta.Version() != documentCRS || meta.Phase() != types.PhaseRequestBody || !documentScore(m.MatchedDatas(), v, 1, true) {
				return nil, ""
			}
		default:
			if !documentControl(m) {
				return nil, ""
			}
		}
	}
	args := documentArguments(v)
	raw, ok := args[key]
	if !ok || len(raw) > 8192 || mathCommandView(raw) != value {
		return nil, ""
	}
	return args, key
}

// Reproduce the pinned CRS rule's t:cmdLine projection for equality only.
// A transformed value is never used as the input to the math parser.
func mathCommandView(raw string) string {
	out := make([]byte, 0, len(raw))
	space := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch c {
		case '"', '\'', '\\', '^':
			continue
		case ' ', ',', ';', '\t', '\r', '\n':
			space = true
			continue
		}
		if space && c != '(' && c != '/' {
			out = append(out, ' ')
		}
		space = false
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out = append(out, c)
	}
	if space {
		out = append(out, ' ')
	}
	return string(out)
}
