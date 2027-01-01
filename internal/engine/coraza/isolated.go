package coraza

import (
	"bytes"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"

	crs "github.com/corazawaf/coraza-coreruleset/v4"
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
	942550: {"942-APPLICATION-ATTACK-SQLI", "sql_injection_score"},
}

// Called only on a complete default phase-2 score denial, with no exclusions.
// Check the entire score history, even for a header match in phase 1.
func (c *DocumentChecks) reviewIsolated(tx types.Transaction, site model.Site, r *http.Request, body []byte, discourse bool) bool {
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
		} else if meta.Phase() != types.PhaseRequestBody {
			return false
		} else if id == 942550 {
			if d.Variable() != variables.RequestCookies || len(body) != 0 || v.RequestBodyProcessor().Get() != "" ||
				len(v.ArgsGet().FindAll()) != 0 || len(v.ArgsPost().FindAll()) != 0 {
				return false
			}
		} else if d.Variable() != variables.Args &&
			!(discourse && id == 930120 && d.Variable() == variables.RequestCookies) {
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
	} else if d.Variable() == variables.RequestCookies {
		// Bind the transformed capture to exactly one original cookie value.
		if id == 930120 && (r.Method != http.MethodPost || len(body) == 0 || v.RequestBodyProcessor().Get() != "URLENCODED" ||
			!documentCarrier(r.Header.Get("Content-Type"), body, v)) {
			return false
		}
		vals := v.RequestCookies().FindString(d.Key())
		if len(vals) != 1 || vals[0].Key() != d.Key() {
			return false
		}
		raw = vals[0].Value()
		decoded, err := url.QueryUnescape(raw)
		match = literalCapture(d)
		if err != nil || decoded != d.Value() || match == "" || len(raw) > 4096 {
			return false
		}
		log := "Matched Data: " + match + " found within REQUEST_COOKIES:" + d.Key() + ": " + decoded
		// The compact JSON proof requires a complete, untruncated log.
		if id == 930120 {
			log = log[:min(len(log), 280)]
		}
		if d.Data() != log {
			return false
		}
	} else {
		if len(body) != 0 || len(v.ArgsPost().FindAll()) != 0 || v.RequestBodyProcessor().Get() != "" {
			return false
		}
		vals := v.ArgsGet().FindString(d.Key())
		if len(vals) != 1 || vals[0].Key() != d.Key() {
			return false
		}
		raw = vals[0].Value()
		if id == 930120 && d.Key() == "scope" {
			// normalizePathWin collapses the two slashes in HTTPS scope
			// URLs. Permit only this change and verify the original tokens
			// independently in the Discourse callback check.
			if !discourse || len(raw) > 256 || strings.ReplaceAll(raw, "https://", "https:/") != d.Value() {
				return false
			}
		} else if raw != d.Value() {
			return false
		}
		if id == 942100 {
			hit, fp := libinjection.IsSQLi(raw)
			if !hit {
				return false
			}
			match = fp
		} else {
			match = literalCapture(d)
		}
		log := "Matched Data: " + match + " found within ARGS:" + d.Key() + ": " + d.Value()
		if match == "" || d.Data() != log[:min(len(log), 280)] {
			return false
		}
	}
	req := r.Clone(r.Context())
	req.Body = http.NoBody
	if len(body) > 0 {
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	if !c.Isolated(site, req, id, d.Key(), raw, match) {
		return false
	}
	if id == 930120 && (d.Variable() == variables.RequestCookies || d.Key() == "scope") {
		return soleFilePhrase(d.Value(), match)
	}
	return true
}

// pmFromFile reports only its first match per value. Recheck the pinned
// ASCII dictionary, including overlapping matches, before clearing a hit.
var filePhrases = sync.OnceValue(func() []string {
	data, err := fs.ReadFile(crs.FS, "@owasp_crs/lfi-os-files.data")
	if err != nil {
		return nil
	}
	var words []string
	for line := range strings.SplitSeq(string(data), "\n") {
		word := strings.TrimSpace(line)
		if word == "" || strings.HasPrefix(word, "#") {
			continue
		}
		if strings.Contains(word, "|") { // Unsupported hex phrases.
			return nil
		}
		words = append(words, strings.ToLower(word))
	}
	return words
})

func soleFilePhrase(value, match string) bool {
	value, match = strings.ToLower(value), strings.ToLower(match)
	found := false
	for _, word := range filePhrases() {
		if i := strings.Index(value, word); i >= 0 {
			if word != match || strings.Contains(value[i+1:], word) {
				return false
			}
			found = true
		}
	}
	return found
}
