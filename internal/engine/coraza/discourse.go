package coraza

import (
	"net/http"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"

	"mogate/internal/engine/discourse"
	"mogate/internal/model"
)

// Only reconsider a complete phase-2 score. Every contributing detection
// must be a known code-example match on the exact same POST argument.
// No virtual patch, direct deny, URI or header match is reviewable.
func (s *state) reviewDiscourse(tx types.Transaction, rules *compiled, site model.Site, r *http.Request, ip string, data []byte) bool {
	view := discourse.Review(r, data)
	if view == nil {
		return false
	}
	// CRS transformations may change the operator input (e.g. Unicode
	// folding). Bind the untransformed post argument instead.
	transaction, ok := tx.(interface {
		Variables() plugintypes.TransactionVariables
	})
	if !ok {
		return false
	}
	vars := transaction.Variables()
	args := vars.ArgsPost().FindString(view.Key)
	if len(args) != 1 || args[0].Key() != view.Key || args[0].Value() != view.Original ||
		vars.RequestBodyError().Get() != "0" || vars.RequestBodyProcessorError().Get() != "0" ||
		vars.ArgumentsLimitReached().Get() != "0" || vars.UrlencodedError().Get() != "0" {
		return false
	}
	matched := false
	for _, m := range tx.MatchedRules() {
		rule := m.Rule()
		if documentControl(m) {
			continue
		}
		if rule.Version() != documentCRS || rule.Phase() != types.PhaseRequestBody {
			return false
		}
		switch rule.ID() {
		case 949110:
			continue
		case 932125, 932230, 932235, 932250, 932370, 934100, 941100, 941110, 941160, 941310, 941390, 942100, 942360:
			if len(m.MatchedDatas()) == 0 {
				return false
			}
			for index, d := range m.MatchedDatas() {
				if rule.ID() == 941310 && index == 1 && d.Variable() == variables.MatchedVars && d.Key() == "ARGS:"+view.Key {
					continue
				}
				if d.Variable() != variables.Args || d.Key() != view.Key {
					return false
				}
			}
			matched = true
		default:
			return false
		}
	}
	if !matched {
		return false
	}
	// Re-evaluate the entire request including prose outside the fences.
	// No further false-positive reviews on the synthetic view.
	return s.inspect(nil, nil, rules, site, view.Request, ip, nil, r.URL.Path, &capturedBody{recheck: true}).Action == ""
}
