package coraza

import (
	"bytes"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"

	"mogate/internal/model"
)

// DocumentMatch names a single body argument or XML text node. Key is the
// ARGS_POST name or, for XML, the full path proved from the original bytes.
// Value is the entire field, verified byte-for-byte against the operator's input.
// It may contain private data and must not be logged.
type DocumentMatch struct {
	ID         int
	Key, Value string
	XML        bool
}

// DocumentChecks binds a verifier and its additional proof capabilities
// atomically. Verify is required, including when Display is provided.
// Optional checks never expand the scope of the other callbacks.
type DocumentChecks struct {
	// Isolated receives a single proven argument or header and its capture.
	Isolated func(model.Site, *http.Request, int, string, string, string) bool
	// JSONNames independently checks the original request and binds the complete
	// set of flattened names and values. It cannot authorize other rule classes.
	JSONNames func(model.Site, *http.Request, map[string]string) bool
	// Math requires a single 932130 capture in a fully bound JSON body.
	Math func(site model.Site, r *http.Request, args map[string]string, key string) bool
	// Program independently binds all JSON arguments and proves that the
	// sole 942230 capture belongs to a comparison in a complete function.
	Program      func(site model.Site, r *http.Request, args map[string]string, key, capture string) bool
	Verify       func(model.Site, *http.Request, []DocumentMatch) bool
	Aggregate    func(string) bool
	CanonicalXML bool
	// UnicodeText receives the original value only after proving an isolated
	// 942100 match on a lossy transformation of that argument.
	UnicodeText func(model.Site, *http.Request, string, string) bool
	// Display independently verifies the complete numeric presentation and
	// rescans the original request. Verify never receives display evidence.
	Display func(model.Site, *http.Request, []DocumentMatch) bool
}

// SetDocumentVerifier requires byte-identical, unescaped values and
// accepts only the original SELECT evidence classes.
func (a *Adapter) SetDocumentVerifier(fn func(model.Site, *http.Request, []DocumentMatch) bool) {
	a.SetDocumentChecks(DocumentChecks{Verify: fn})
}

// SetDocumentChecks requires an independent binding to the original body.
// CanonicalXML requires the verifier to reconstruct the exact wire value.
func (a *Adapter) SetDocumentChecks(checks DocumentChecks) {
	if checks.Verify == nil {
		a.document.Store(nil)
		return
	}
	a.document.Store(&checks)
}

// This review depends on the embedded rule metadata and scoring actions.
// An upgrade requires checking those assumptions before re-enabling it.
const documentCRS = "OWASP_CRS/4.25.0"

func (verify *DocumentChecks) review(tx types.Transaction, site model.Site, r *http.Request, captured *capturedBody, defaultJSON bool) bool {
	body := captured.data
	if verify.Verify == nil || !site.Engines.Semantic || r.URL == nil || r.URL.Path == "" || r.URL.RawPath != "" ||
		r.URL.Opaque != "" || r.URL.RequestURI() != r.URL.Path || r.URL.RawQuery != "" ||
		r.RequestURI != "" && r.RequestURI != r.URL.Path ||
		r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodPatch ||
		len(body) == 0 || len(body) > 16<<10 || int64(len(body)) != r.ContentLength ||
		len(r.Header.Values("Content-Length")) != 1 || r.Header.Get("Content-Length") != strconv.Itoa(len(body)) ||
		len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 ||
		len(r.Header.Values("Transfer-Encoding")) != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 ||
		!utf8.Valid(body) || bytes.IndexByte(body, 0) >= 0 {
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
	if v.RequestBodyLength().Get() != r.Header.Get("Content-Length") ||
		v.RequestBodyError().Get() != "0" || v.RequestBodyProcessorError().Get() != "0" ||
		v.ArgumentsLimitReached().Get() != "0" || v.UrlencodedError().Get() != "0" ||
		v.InboundDataError().Get() != "" || v.MultipartStrictError().Get() != "" ||
		len(v.ArgsGet().FindAll()) != 0 || len(v.ArgsPath().FindAll()) != 0 {
		return false
	}
	rules := tx.MatchedRules()
	review := verify.Verify
	display := verify.Display != nil && slices.ContainsFunc(rules, func(m types.MatchedRule) bool {
		return m.Rule().ID() == 932235
	})
	if display {
		if len(site.SemanticEditors) != 0 || site.CRSOverride.Enabled ||
			site.Mode != "" && site.Mode != "protect" {
			return false
		}
		review = verify.Display
	}
	ct := r.Header.Get("Content-Type")
	var node *xmlDocumentNode
	if v.RequestBodyProcessor().Get() == "XML" {
		if !verify.CanonicalXML && bytes.IndexByte(body, '&') >= 0 {
			return false
		}
		node = documentXMLNode(ct, body, v, display)
		if node == nil {
			return false
		}
	}
	if !display && !site.MergedPlain &&
		defaultJSON && (verify.JSONNames != nil || verify.Math != nil || verify.Program != nil) &&
		v.RequestBodyProcessor().Get() == "JSON" && documentCarrier(ct, body, v) {
		clone := func() *http.Request {
			request := r.Clone(r.Context())
			request.Body = io.NopCloser(bytes.NewReader(body))
			return request
		}
		if verify.Math != nil && len(site.SemanticEditors) == 0 {
			if args, key := mathEvidence(tx.ID(), rules, v); args != nil {
				captured.mathReviewed = verify.Math(site, clone(), args, key)
				return captured.mathReviewed
			}
		}
		if verify.JSONNames != nil {
			if names := projectedNames(tx.ID(), rules, v); len(names) > 0 {
				return verify.JSONNames(site, clone(), names)
			}
		}
		if verify.Program != nil && len(site.SemanticEditors) == 0 {
			if args, key, capture := programEvidence(tx.ID(), rules, v); args != nil {
				return verify.Program(site, clone(), args, key, capture)
			}
		}
	}
	matches := documentContributions(tx.ID(), rules, v, node, display)
	if len(matches) == 0 || node == nil && !documentCarrier(ct, body, v) {
		return false
	}
	for _, m := range matches {
		if m.ID == 942230 && (verify.Aggregate == nil || !verify.Aggregate(m.Value)) {
			return false
		}
	}
	// Isolate the callback from the origin's replay reader and the ordinary
	// false-positive verifier. Neither acceptance nor rejection consumes it.
	request := r.Clone(r.Context())
	request.Body = io.NopCloser(bytes.NewReader(body))
	return review(site, request, matches)
}

func documentCarrier(ct string, body []byte, v plugintypes.TransactionVariables) bool {
	media, opts, err := mime.ParseMediaType(ct)
	if err != nil || strings.Contains(ct, "*") || strings.Count(ct, ";") != len(opts) {
		return false
	}
	processor := v.RequestBodyProcessor().Get()
	if media == "multipart/form-data" {
		return processor == "MULTIPART" && len(opts) == 1 &&
			documentMultipart(ct, opts["boundary"], body, v)
	}
	if len(opts) != 0 && (len(opts) != 1 || !strings.EqualFold(opts["charset"], "utf-8")) {
		return false
	}
	return media == "application/json" && processor == "JSON" ||
		media == "application/x-www-form-urlencoded" && processor == "URLENCODED"
}

// The argument-only path has no raw XML proof and cannot accept XML data.
func documentMatches(txID string, rules []types.MatchedRule, v plugintypes.TransactionVariables) []DocumentMatch {
	return collectDocumentMatches(txID, rules, v, nil)
}

func collectDocumentMatches(txID string, rules []types.MatchedRule, v plugintypes.TransactionVariables, node *xmlDocumentNode) []DocumentMatch {
	return documentContributions(txID, rules, v, node, false)
}

// Use the full transaction, not the subset chosen for the event message.
// Each eligible rule scores five per match. 942100 uses multiMatch, so
// distinct transformed views can score twice even on one argument.
func documentContributions(txID string, rules []types.MatchedRule, v plugintypes.TransactionVariables, node *xmlDocumentNode, display bool) []DocumentMatch {
	processor := v.RequestBodyProcessor().Get()
	if txID == "" || len(rules) == 0 || (processor == "XML") != (node != nil) ||
		display && !orderedDocumentTransaction(rules, processor, []int{932235, 932260}, nil) {
		return nil
	}
	var matches []DocumentMatch
	multipart := processor == "MULTIPART"
	initialized := false
	for index, m := range rules {
		meta := m.Rule()
		if m.TransactionID() != txID {
			return nil
		}
		if index == len(rules)-1 {
			if meta.ID() != 949110 || meta.Version() != documentCRS || meta.Phase() != types.PhaseRequestBody ||
				initialized != (multipart || node != nil) || len(matches) == 0 || display && len(matches) != 2 || !documentScore(m.MatchedDatas(), v, len(matches), display) {
				return nil
			}
			return matches
		}
		id := meta.ID()
		if id == 922140 || id == 200000 {
			if initialized || len(matches) != 0 ||
				id == 922140 && (!multipart || !documentMultipartControl(m, v)) ||
				id == 200000 && (node == nil || !documentXMLControl(m)) {
				return nil
			}
			initialized = true
			continue
		}
		file := "@owasp_crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf"
		switch id {
		case 942100, 942360, 942230:
			if display {
				return nil
			}
		case 932235, 932260:
			if !display {
				return nil
			}
			file = "@owasp_crs/REQUEST-932-APPLICATION-ATTACK-RCE.conf"
		default:
			if node != nil && id == 200001 || !documentControl(m) {
				return nil
			}
			continue
		}
		if meta.Version() != documentCRS || meta.File() != file ||
			meta.Phase() != types.PhaseRequestBody || meta.Severity() != types.RuleSeverityCritical ||
			len(m.MatchedDatas()) != 1 || len(matches) >= 3 {
			return nil
		}
		data := m.MatchedDatas()[0]
		if data.ChainLevel() != 0 || data.Key() == "" || data.Value() == "" || display && !displayCapture(m, data) {
			return nil
		}
		match := DocumentMatch{ID: id, Key: data.Key(), Value: data.Value()}
		if node != nil {
			if data.Variable() != variables.XML || data.Key() != "/*" || data.Value() != node.value {
				return nil
			}
			match.XML, match.Key = true, node.path
		} else {
			// ARGS hides the source. Require a unique POST entry with its
			// original spelling and prohibit even a harmless-looking rewrite.
			args := v.ArgsPost().FindString(data.Key())
			if data.Variable() != variables.Args || len(args) != 1 ||
				args[0].Key() != data.Key() || args[0].Value() != data.Value() {
				return nil
			}
		}
		for _, prior := range matches {
			if prior.ID == id || prior.Key != match.Key || prior.Value != match.Value {
				return nil
			}
		}
		matches = append(matches, match)
	}
	return nil
}

func documentScore(data []types.MatchData, v plugintypes.TransactionVariables, count int, rce bool) bool {
	category := "sql_injection_score"
	if rce {
		category = "rce_score"
	}
	return categoryScore(data, v, count, category)
}

func categoryScore(data []types.MatchData, v plugintypes.TransactionVariables, count int, category string) bool {
	score := strconv.Itoa(5 * count)
	if len(data) != 1 || data[0].Variable() != variables.TX || data[0].ChainLevel() != 0 ||
		data[0].Key() != "blocking_inbound_anomaly_score" || data[0].Value() != score {
		return false
	}
	eq := func(key, want string) bool {
		got := v.TX().Get(key)
		return len(got) == 1 && got[0] == want
	}
	if !eq(category, score) {
		return false
	}
	for _, other := range []string{"rce_score", "sql_injection_score", "xss_score", "rfi_score", "lfi_score", "php_injection_score", "http_violation_score", "session_fixation_score"} {
		if other != category && !eq(other, "0") {
			return false
		}
	}
	return eq("blocking_paranoia_level", "1") && eq("detection_paranoia_level", "1") &&
		eq("inbound_anomaly_score_threshold", "5") &&
		eq("critical_anomaly_score", "5") &&
		eq("inbound_anomaly_score_pl1", score) && eq("inbound_anomaly_score_pl2", "0") &&
		eq("inbound_anomaly_score_pl3", "0") && eq("inbound_anomaly_score_pl4", "0") &&
		eq("blocking_inbound_anomaly_score", score) && eq("detection_inbound_anomaly_score", score)
}

// Common setup records, in the order emitted by the pinned CRS.
var documentSetup = []int{
	900990, 100001, 901110, 901111, 901115, 901130, 901140, 901141, 901142, 901143,
	901162, 901168, 901163, 901164, 901165, 901171, 901510, 901167, 901169, 901170, 901200, 901400,
}

// MatchedRules includes nolog initialization, level guards and score
// bookkeeping. Explicitly recognize those controls only. A new or silent
// detection is never assumed to be a control.
func documentControl(m types.MatchedRule) bool {
	r := m.Rule()
	if m.Message() != "" || r.Severity() != types.RuleSeverityUnset {
		return false
	}
	id := r.ID()
	if id == 100001 || id == 200001 { // connector settings and JSON processor
		return r.Phase() == types.PhaseRequestHeaders
	}
	if r.Version() != documentCRS {
		return false
	}
	if id < 910000 && slices.Contains(documentSetup, id) || id == 941010 || id == 949052 || id == 949152 {
		return r.Phase() == types.PhaseRequestHeaders
	}
	switch id {
	case 920539, 949059, 949159, 949060, 949160:
		return r.Phase() == types.PhaseRequestBody
	}
	switch id / 1000 {
	case 911, 913, 920, 921, 930, 931, 932, 933, 934, 941, 942, 943, 944, 949:
		// PL1 skips PL2 and higher in each inbound rule group.
		return id%1000 == 13 && r.Phase() == types.PhaseRequestHeaders ||
			id%1000 == 14 && r.Phase() == types.PhaseRequestBody
	}
	return false
}
