package coraza

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
	"github.com/corazawaf/libinjection-go"

	"mogate/internal/model"
)

type isolatedRule struct{ file, category string }

var isolatedRules = map[int]isolatedRule{
	921140: {"921-PROTOCOL-ATTACK", "http_violation_score"},
	930120: {"930-APPLICATION-ATTACK-LFI", "lfi_score"},
	932235: {"932-APPLICATION-ATTACK-RCE", "rce_score"},
	942100: {"942-APPLICATION-ATTACK-SQLI", "sql_injection_score"},
}

// Called only on a complete default phase-2 score denial, with no exclusions.
// Check the entire score history, even for a header match in phase 1.
func (c *DocumentChecks) reviewIsolated(tx types.Transaction, site model.Site, r *http.Request, body []byte) bool {
	if c.Isolated == nil || !site.Engines.Semantic || site.MergedPlain || len(site.SemanticEditors) > 0 ||
		tx.ID() == "" || len(body) > 16<<10 || int64(len(body)) != r.ContentLength {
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
	if v.RequestBodyLength().Get() != strconv.Itoa(len(body)) || v.RequestBodyError().Get() != "0" || v.RequestBodyProcessorError().Get() != "0" ||
		v.ArgumentsLimitReached().Get() != "0" || v.UrlencodedError().Get() != "0" || v.InboundDataError().Get() != "" || len(v.ArgsPath().FindAll()) != 0 {
		return false
	}
	var id int
	var d types.MatchData
	rules := tx.MatchedRules()
	for i, m := range rules {
		meta := m.Rule()
		if tx.ID() != m.TransactionID() {
			return false
		}
		if i == len(rules)-1 {
			if id == 0 || meta.ID() != 949110 || meta.Version() != documentCRS || meta.Phase() != types.PhaseRequestBody ||
				!categoryScore(m.MatchedDatas(), v, 1, isolatedRules[id].category) {
				return false
			}
			break
		}
		if documentControl(m) {
			continue
		}
		if meta.ID() == 901340 && len(body) == 0 && meta.Phase() == types.PhaseRequestHeaders && meta.Version() == documentCRS {
			continue
		}
		spec, ok := isolatedRules[meta.ID()]
		if !ok || id != 0 || meta.Version() != documentCRS || meta.File() != "@owasp_crs/REQUEST-"+spec.file+".conf" ||
			meta.Severity() != types.RuleSeverityCritical || len(m.MatchedDatas()) != 1 {
			return false
		}
		id = meta.ID()
		d = m.MatchedDatas()[0]
		if d.ChainLevel() != 0 || d.Data() != m.Data() || d.Key() == "" {
			return false
		}
		if id == 921140 {
			if meta.Phase() != types.PhaseRequestHeaders || d.Variable() != variables.RequestHeaders {
				return false
			}
		} else if meta.Phase() != types.PhaseRequestBody || d.Variable() != variables.Args {
			return false
		}
	}
	if id == 0 {
		return false
	}
	var raw, match string
	if id == 921140 {
		vals := r.Header.Values(d.Key())
		if len(vals) != 1 {
			return false
		}
		raw = vals[0]
		decoded, err := url.QueryUnescape(raw)
		if err != nil || decoded != d.Value() || !strings.Contains(decoded, "\n") || strings.Contains(decoded, "\r") {
			return false
		}
	} else {
		if len(body) != 0 || len(v.ArgsPost().FindAll()) != 0 || v.RequestBodyProcessor().Get() != "" {
			return false
		}
		vals := v.ArgsGet().FindString(d.Key())
		if len(vals) != 1 || vals[0].Key() != d.Key() || vals[0].Value() != d.Value() {
			return false
		}
		raw = d.Value()
		if id == 942100 {
			hit, fp := libinjection.IsSQLi(raw)
			if !hit {
				return false
			}
			match = fp
		} else {
			match = literalCapture(d)
		}
		log := "Matched Data: " + match + " found within ARGS:" + d.Key() + ": " + raw
		if match == "" || d.Data() != log[:min(len(log), 280)] {
			return false
		}
	}
	req := r.Clone(r.Context())
	req.Body = http.NoBody
	if len(body) > 0 {
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	return c.Isolated(site, req, id, d.Key(), raw, match)
}
