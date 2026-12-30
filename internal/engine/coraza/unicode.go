package coraza

import (
	"bytes"
	"io"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
	"github.com/corazawaf/libinjection-go"

	"mogate/internal/model"
)

// Called only for a completed, unexcluded phase-2 score denial. The semantic
// verifier separately binds the decoded argument to the original HTTP bytes.
func (checks *DocumentChecks) reviewUnicode(tx types.Transaction, site model.Site, r *http.Request, body []byte) bool {
	if checks.UnicodeText == nil || !site.Engines.Semantic || site.MergedPlain || r.URL == nil ||
		len(body) > 16<<10 || int64(len(body)) != r.ContentLength {
		return false
	}
	view, ok := tx.(interface {
		Variables() plugintypes.TransactionVariables
		LastPhase() types.RulePhase
	})
	if !ok || view.LastPhase() != types.PhaseRequestBody {
		return false
	}
	v := view.Variables()
	if v.RequestBodyLength().Get() != strconv.Itoa(len(body)) || v.RequestBodyError().Get() != "0" ||
		v.RequestBodyProcessorError().Get() != "0" || v.ArgumentsLimitReached().Get() != "0" ||
		v.UrlencodedError().Get() != "0" || v.InboundDataError().Get() != "" || len(v.ArgsPath().FindAll()) != 0 {
		return false
	}
	query := len(body) == 0
	args := v.ArgsGet()
	if query {
		if v.RequestBodyProcessor().Get() != "" || len(v.ArgsPost().FindAll()) != 0 {
			return false
		}
	} else {
		if v.RequestBodyProcessor().Get() != "URLENCODED" || len(v.ArgsGet().FindAll()) != 0 || !documentCarrier(r.Header.Get("Content-Type"), body, v) {
			return false
		}
		args = v.ArgsPost()
	}
	m := unicodeContribution(tx.ID(), tx.MatchedRules(), v, query)
	if m == nil {
		return false
	}
	d := m.MatchedDatas()[0]
	original := args.FindString(d.Key())
	if len(original) != 1 || original[0].Key() != d.Key() || !lossySQLMatch(original[0].Value(), d, m.Data()) {
		return false
	}
	request := r.Clone(r.Context())
	request.Body = http.NoBody
	if !query {
		request.Body = io.NopCloser(bytes.NewReader(body))
	}
	return checks.UnicodeText(site, request, d.Key(), original[0].Value())
}

// One scoring event, including multiMatch views. Never infer isolation from
// the highest-ranked rule shown in the event log.
func unicodeContribution(id string, rules []types.MatchedRule, v plugintypes.TransactionVariables, query bool) types.MatchedRule {
	var hit types.MatchedRule
	for i, m := range rules {
		meta := m.Rule()
		if id == "" || m.TransactionID() != id {
			return nil
		}
		switch meta.ID() {
		case 901340: // CRS enables body inspection when no processor was selected.
			if !query || meta.Version() != documentCRS || meta.Phase() != types.PhaseRequestHeaders {
				return nil
			}
		case 942100:
			if hit != nil || meta.Phase() != types.PhaseRequestBody || meta.Version() != documentCRS ||
				meta.File() != "@owasp_crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf" ||
				meta.Severity() != types.RuleSeverityCritical || len(m.MatchedDatas()) != 1 {
				return nil
			}
			d := m.MatchedDatas()[0]
			if d.Variable() != variables.Args || d.ChainLevel() != 0 || d.Key() == "" || d.Data() != m.Data() {
				return nil
			}
			hit = m
		case 949110:
			if i != len(rules)-1 || meta.Version() != documentCRS || meta.Phase() != types.PhaseRequestBody ||
				!documentScore(m.MatchedDatas(), v, 1, false) {
				return nil
			}
			return hit
		default:
			if !documentControl(m) {
				return nil
			}
		}
	}
	return nil
}

// Reproduce only the simple BMP low-byte case of utf8toUnicode/urlDecodeUni.
// Best-fit substitutions, other transforms and printable lookalikes cannot
// establish this proof. Do not reconstruct matches from redacted log excerpts.
func lossySQLMatch(raw string, d types.MatchData, data string) bool {
	if len(raw) > 2048 || !utf8.ValidString(raw) || len(d.Value()) >= len(raw) {
		return false
	}
	var low strings.Builder
	control := false
	for _, r := range raw {
		if r > 0xffff || r < ' ' || r == '%' || r == '+' {
			return false
		}
		control = control || byte(r) < ' '
		low.WriteByte(byte(r))
	}
	if !control || low.String() != d.Value() {
		return false
	}
	if hit, _ := libinjection.IsSQLi(raw); hit {
		return false
	}
	hit, fingerprint := libinjection.IsSQLi(d.Value())
	return hit && data == "Matched Data: "+fingerprint+" found within ARGS:"+d.Key()+": "+d.Value()
}
