// Package coraza inspects inbound HTTP transactions using the embedded OWASP CRS.
package coraza

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"

	"mogate/internal/model"
)

type state struct {
	presets       []model.Preset
	discourseSite string
	config        model.CorazaConfig
	groups        []model.CorazaGroup
	rules         *compiled
	base          fingerprint
	variants      sync.Map // fingerprint -> *compiled
}
type fpVerifier func(model.Site, *http.Request, []int) bool

type exemptRulesKey struct{}

// WithExemptRuleIDs scopes numeric Coraza exclusions to this request, including
// any second transaction used to inspect the normalized target.
func WithExemptRuleIDs(ctx context.Context, ids []int) context.Context {
	return context.WithValue(ctx, exemptRulesKey{}, slices.Clone(ids))
}

func exemptRuleIDs(ctx context.Context) []int {
	ids, _ := ctx.Value(exemptRulesKey{}).([]int)
	return ids
}

type Adapter struct {
	current  atomic.Pointer[state]
	verifier atomic.Pointer[fpVerifier]
	document atomic.Pointer[DocumentChecks]
}

func (a *Adapter) SetFPVerifier(fn func(model.Site, *http.Request, []int) bool) {
	if fn == nil {
		a.verifier.Store(nil)
		return
	}
	verify := fpVerifier(fn)
	a.verifier.Store(&verify)
}

func (a *Adapter) Reload(config model.CorazaConfig, groups []model.CorazaGroup, sites ...model.Site) error {
	return a.ReloadPolicy(model.Policy{Coraza: config, Groups: groups, Sites: sites})
}
func (a *Adapter) ReloadPolicy(policy model.Policy) error {
	config, groups, sites := policy.Coraza, policy.Groups, policy.Sites
	patches, err := patchRules(policy.Patches)
	if err != nil {
		return err
	}
	if config != (model.CorazaConfig{}) && (config.ParanoiaLevel < 1 || config.ParanoiaLevel > 4 || config.AnomalyThreshold < 1) {
		return fmt.Errorf("invalid Coraza paranoia_level or anomaly_threshold")
	}
	s := &state{
		config: config, groups: GroupCounts(groups),
		base: fingerprint{limits: defaultLimits(), patches: patches, level: config.ParanoiaLevel, threshold: config.AnomalyThreshold},
	}
	for _, preset := range policy.Presets {
		if preset.ID == model.DiscoursePreset {
			if preset.Enabled {
				if preset.SiteID == "" || preset.SiteID == "*" || s.discourseSite != "" {
					return fmt.Errorf("Discourse requires a single site")
				}
				s.discourseSite = preset.SiteID
			}
			continue // Never apply path-wide rule exclusions, even on restore.
		}
		if preset.Enabled {
			preset.Paths = slices.Clone(preset.Paths)
			preset.ExcludedRules = slices.Clone(preset.ExcludedRules)
			s.presets = append(s.presets, preset)
		}
	}
	for _, g := range groups {
		if !g.Enabled {
			s.base.disabled |= groupBits[g.ID]
		}
	}
	if config.Enabled {
		rules, err := compile(s.base)
		if err != nil {
			return err
		}
		s.rules = rules
	}
	for _, site := range sites {
		if err := ValidateOverride(site.CRSOverride); err != nil {
			return fmt.Errorf("site %s: %w", site.ID, err)
		}
		if config.Enabled && site.Enabled && site.Engines.Coraza && site.CRSOverride.Enabled {
			if _, err := s.forSite(site); err != nil {
				return fmt.Errorf("site %s: %w", site.ID, err)
			}
		}
	}
	a.current.Store(s)
	return nil
}

// Most requests touch only immutable state. A site added independently of a
// policy reload may need a first-use build through the same shared cache.
func (s *state) forSite(site model.Site) (*compiled, error) {
	if !site.CRSOverride.Enabled || s.rules == nil {
		return s.rules, nil
	}
	f, err := s.base.override(site.CRSOverride)
	if err != nil {
		return nil, err
	}
	if f == s.base {
		return s.rules, nil
	}
	if hit, ok := s.variants.Load(f); ok {
		return hit.(*compiled), nil
	}
	rules, err := compile(f)
	if err != nil {
		return nil, err
	}
	s.variants.Store(f, rules)
	return rules, nil
}

func (a *Adapter) Snapshot() (model.CorazaConfig, []model.CorazaGroup) {
	if s := a.current.Load(); s != nil {
		return s.config, slices.Clone(s.groups)
	}
	return model.CorazaConfig{}, nil
}

func (a *Adapter) Detect(site model.Site, r *http.Request, ip string, except func(string) bool) model.Verdict {
	s := a.current.Load()
	if s == nil || s.rules == nil || !site.Engines.Coraza {
		return model.Verdict{}
	}
	rules, err := s.forSite(site)
	if err != nil {
		return model.Verdict{Engine: "coraza", AttackType: "WAF", RuleID: "crs-override", RuleMsg: "CRS override unavailable", Action: "block", StatusCode: http.StatusServiceUnavailable}
	}
	defer runtime.KeepAlive(rules)
	uri := r.RequestURI
	if uri == "" {
		uri = r.URL.RequestURI()
	}
	normalized, nul := normalizeURI(uri)
	if nul && (except == nil || !except("uri-null-byte")) {
		return model.Verdict{Engine: "coraza", AttackType: "Evasion", RuleID: "uri-null-byte", RuleMsg: "Null byte in request target", Action: "block", StatusCode: http.StatusForbidden}
	}
	// Preserve raw-target rules and evaluate a second view only for nested
	// encodings. Share one capture, even for large multipart requests.
	var body capturedBody
	defer body.finish(r)
	verify := a.verifier.Load()
	var document *DocumentChecks
	if normalized == uri && !nul && except == nil && len(exemptRuleIDs(r.Context())) == 0 {
		document = a.document.Load()
	}
	if v := s.inspect(verify, document, rules, site, r, ip, except, uri, &body); v.Action != "" || normalized == uri {
		return v
	}
	return s.inspect(verify, nil, rules, site, r, ip, except, normalized, &body)
}

func (s *state) inspect(verify *fpVerifier, document *DocumentChecks, rules *compiled, site model.Site, r *http.Request, ip string, except func(string) bool, uri string, body *capturedBody) model.Verdict {
	ids := exemptRuleIDs(r.Context())
	checkArgs := !slices.Contains(ids, 200006) && (except == nil || !except("200006"))
	// Count before ProcessURI can discard excess arguments. The wire target
	// and the forwarded query can differ after an upstream rewrite.
	queryArgs := 0
	if checkArgs {
		_, raw, _ := strings.Cut(uri, "?")
		queryArgs = argumentCount(raw)
		if raw != r.URL.RawQuery {
			queryArgs = max(queryArgs, argumentCount(r.URL.RawQuery))
		}
		if queryArgs > maxArgs {
			return argumentLimitError()
		}
	}
	tx := rules.waf.NewTransaction()
	defer tx.Close()
	if s.applyPresets(tx, site.ID, r.URL.Path) {
		// Document review requires a transaction with no rule exclusions.
		document = nil
	}
	// Remove the targeted deny rule before evaluation so an exception
	// cannot mask independent CRS matches later in the transaction.
	if remover, ok := tx.(interface{ RemoveRuleByID(int) }); ok {
		for _, id := range ids {
			remover.RemoveRuleByID(id)
		}
		// Direct adapter callers (including decoded frame inspection) may
		// supply only the predicate. Resolve it before a patch can interrupt.
		if ids == nil && except != nil {
			for _, raw := range rules.ruleIDs {
				if except(raw) {
					id, _ := strconv.Atoi(raw)
					remover.RemoveRuleByID(id)
				}
			}
		} else if except != nil && !slices.Contains(ids, 200004) && except("200004") {
			remover.RemoveRuleByID(200004)
		}
	}

	_, port, _ := net.SplitHostPort(r.RemoteAddr)
	clientPort, _ := strconv.Atoi(port)
	serverIP, serverPort := "", site.ListenPort
	if addr, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr); ok {
		serverIP, serverPort = addr.IP.String(), addr.Port
	}
	tx.ProcessConnection(ip, clientPort, serverIP, serverPort)
	// ProcessURI in Coraza v3 parses the raw query into ARGS_GET.
	tx.ProcessURI(uri, r.Method, r.Proto)
	tx.SetServerName(r.Host)
	if r.Host != "" {
		tx.AddRequestHeader("Host", r.Host)
	}
	for key, values := range r.Header {
		for _, value := range values {
			if strings.EqualFold(key, "Host") && value == r.Host {
				continue
			}
			tx.AddRequestHeader(key, value)
		}
	}
	for _, encoding := range r.TransferEncoding {
		tx.AddRequestHeader("Transfer-Encoding", encoding)
	}
	if in := tx.ProcessRequestHeaders(); in != nil {
		return rules.verdict(tx, in, except, verify, site, r, nil)
	}
	if r.Body != nil && r.Body != http.NoBody && tx.IsRequestBodyAccessible() {
		limit := rules.limits.total
		if rules.limits.nonFile < limit && !isMultipart(r.Header.Get("Content-Type")) {
			limit = rules.limits.nonFile
		}
		if r.ContentLength > int64(limit) {
			return rules.limits.overflow(limit, r.ContentLength, 0)
		}
		if body.data == nil {
			data, err := body.capture(r, limit)
			if err == errInspectionBusy {
				return model.Verdict{Engine: "coraza", RuleID: "inspection-capacity", RuleMsg: "Large request inspection busy", Action: "block", StatusCode: http.StatusServiceUnavailable}
			}
			if err != nil {
				return bodyError(http.StatusBadRequest)
			}
			if len(data) > limit {
				return rules.limits.overflow(limit, r.ContentLength, len(data))
			}
			if len(data) > rules.limits.nonFile {
				nonFile, ok := multipartNonFileBytes(data, r.Header.Get("Content-Type"))
				if !ok || nonFile > int64(rules.limits.nonFile) {
					reason := "multipart 解析失败，无法核实非文件大小"
					if ok {
						reason = "非文件部分超限 · 实测非文件部分 " + model.BodyBytes(nonFile)
					}
					return rules.limits.bodyRejection(reason, "请求体实测 "+model.BodyBytes(int64(len(data))))
				}
			}
			body.data = data
		}
		if checkArgs && len(body.data) > 0 {
			media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if media == "application/x-www-form-urlencoded" && queryArgs+bytes.Count(body.data, []byte("&"))+1 > maxArgs {
				return argumentLimitError()
			}
		}
		// Check external declarations and schema references before the
		// XML processor consumes the bounded body and populates ARGS.
		if bytes.Contains(body.data, []byte("<")) && externalDTD.Match(body.data) && (except == nil || !except("xxe-external-dtd")) {
			return model.Verdict{Engine: "coraza", AttackType: "XXE", RuleID: "xxe-external-dtd", RuleMsg: "External XML document type or schema", Action: "block", StatusCode: 403}
		}
		in, n, err := tx.WriteRequestBody(body.data)
		if in != nil {
			return rules.verdict(tx, in, except, verify, site, r, body.data)
		}
		if err != nil || n != len(body.data) {
			return bodyError(http.StatusBadRequest)
		}
	}
	// Phase 2 also evaluates the total inbound score on bodyless requests.
	in, err := tx.ProcessRequestBody()
	if in != nil {
		if err == nil && !site.MergedPlain && !body.recheck && s.discourseSite != "" && s.discourseSite == site.ID &&
			in.RuleID == 949110 && in.Status == http.StatusForbidden && except == nil && len(ids) == 0 &&
			s.reviewDiscourse(tx, rules, site, r, ip, body.data) {
			return model.Verdict{}
		}
		// A document cannot explain a header interruption, a partial write,
		// or an incomplete transaction. Only the phase-2 score can qualify.
		if err == nil && document != nil && in.RuleID == 949110 && in.Status == http.StatusForbidden &&
			(document.review(tx, site, r, body.data, rules.jsonNamesReview) || document.reviewUnicode(tx, site, r, body.data)) {
			return model.Verdict{}
		}
		return rules.verdict(tx, in, except, verify, site, r, body.data)
	}
	if err != nil {
		return bodyError(http.StatusBadRequest)
	}
	return model.Verdict{}
}

func argumentCount(raw string) int {
	if raw == "" {
		return 0
	}
	return strings.Count(raw, "&") + 1
}

func argumentLimitError() model.Verdict {
	return model.Verdict{Engine: "coraza", AttackType: "Protocol", RuleID: "200006", RuleMsg: "Request argument count exceeds limit (1000)", Action: "block", StatusCode: http.StatusBadRequest}
}

type replay struct {
	io.Reader
	io.Closer
}
type readFailure struct{ err error }

func (e readFailure) Read([]byte) (int, error) { return 0, e.err }

func isMultipart(contentType string) bool {
	media, params, err := mime.ParseMediaType(contentType)
	return err == nil && media == "multipart/form-data" && params["boundary"] != ""
}

// Limit concurrent large inspections across sites and reloads. Small requests
// use the original path. The reservation covers both URI passes.
const inspectionBudget = 64 << 20

var inspecting atomic.Int64
var errInspectionBusy = errors.New("large request inspection busy")

type capturedBody struct {
	recheck  bool
	data     []byte
	reserved int64
}

func reserveInspection(size int64) bool {
	for {
		used := inspecting.Load()
		if used+size > inspectionBudget {
			return false
		}
		if inspecting.CompareAndSwap(used, used+size) {
			return true
		}
	}
}

type budgetKey struct{}

// TrackReplay keeps the large-body reservation through downstream processing.
// The handler owns cleanup even if a later stage replaces the replay reader,
// responds locally or leaves the body unread.
func TrackReplay(r *http.Request) (*http.Request, func()) {
	var held int64
	ctx := context.WithValue(r.Context(), budgetKey{}, &held)
	return r.WithContext(ctx), func() {
		if held != 0 {
			inspecting.Add(-held)
			held = 0
		}
	}
}

func (b *capturedBody) finish(r *http.Request) {
	if b.reserved == 0 {
		return
	}
	if held, ok := r.Context().Value(budgetKey{}).(*int64); ok {
		*held += b.reserved
	} else {
		inspecting.Add(-b.reserved)
	}
}

func (b *capturedBody) capture(r *http.Request, limit int) ([]byte, error) {
	src := r.Body
	data, err := io.ReadAll(io.LimitReader(src, int64(min(maxBody, limit))+1))
	if err == nil && len(data) > maxBody && limit > maxBody {
		// Reserve only after receiving more than the default limit. For chunked
		// requests the declared size is unknown, so charge the configured maximum.
		size := int64(limit)
		if r.ContentLength > maxBody && r.ContentLength <= size {
			size = r.ContentLength
		}
		if !reserveInspection(size) {
			r.Body = replay{io.MultiReader(bytes.NewReader(data), src), src}
			return nil, errInspectionBusy
		}
		b.reserved = size
		// Grow only as bytes arrive. A short chunked request must not allocate
		// the full configured ceiling. Keep a single extra byte to detect overflow.
		for len(data) < int(size)+1 {
			if len(data) == cap(data) {
				grown := make([]byte, len(data), min(2*cap(data), int(size)+1))
				copy(grown, data)
				data = grown
			}
			n, readErr := src.Read(data[len(data):min(cap(data), int(size)+1)])
			data = data[:len(data)+n]
			if readErr != nil {
				if readErr != io.EOF {
					err = readErr
				}
				break
			}
		}
		if err == nil && int64(len(data)) > size && size < int64(limit) {
			// A reader that contradicts Content-Length must never grow past its reservation.
			r.Body = replay{io.MultiReader(bytes.NewReader(data), src), src}
			return nil, io.ErrUnexpectedEOF
		}
	}
	var tail io.Reader = src
	if err != nil {
		tail = readFailure{err}
	}
	// Keep the original closer and any unread suffix, including in observe mode.
	r.Body = replay{io.MultiReader(bytes.NewReader(data), tail), src}
	return data, err
}

// Coraza 3.9 parses SecRequestBodyNoFilesLimit but does not enforce it.
// Only larger multipart uploads need a pass to subtract actual file bytes.
func multipartNonFileBytes(data []byte, contentType string) (int64, bool) {
	media, params, err := mime.ParseMediaType(contentType)
	if err != nil || media != "multipart/form-data" || params["boundary"] == "" {
		return 0, false
	}
	reader := multipart.NewReader(bytes.NewReader(data), params["boundary"])
	nonFile := int64(len(data))
	for {
		part, err := reader.NextRawPart()
		if err == io.EOF {
			return nonFile, true
		}
		if err != nil {
			return 0, false
		}
		if part.FileName() != "" {
			size, err := io.Copy(io.Discard, part)
			if err != nil {
				return 0, false
			}
			nonFile -= size
		}
	}
}

func bodyError(status int) model.Verdict {
	return model.Verdict{Engine: "coraza", AttackType: "WAF", RuleID: "request-body", RuleMsg: http.StatusText(status), Action: "block", StatusCode: status}
}

func (limits bodyLimits) overflow(limit int, declared int64, read int) model.Verdict {
	reason := "请求体总量超限"
	if limit < limits.total {
		reason = "非文件部分超限"
	}
	return limits.bodyRejection(reason, model.BodySizeEvidence(declared, int64(read)))
}

func (limits bodyLimits) bodyRejection(reason, size string) model.Verdict {
	v := bodyError(http.StatusRequestEntityTooLarge)
	v.RuleMsg += " · " + reason + " · " + size + " · 总量上限 " + model.BodyBytes(int64(limits.total)) + " · 非文件上限 " + model.BodyBytes(int64(limits.nonFile))
	return v
}

// verdict names virtual patch hits, which have no CRS category of their own.
func (c *compiled) verdict(tx types.Transaction, in *types.Interruption, except func(string) bool, verify *fpVerifier, site model.Site, r *http.Request, body []byte) model.Verdict {
	v := c.limits.verdict(tx, in, except, verify, site, r, body)
	if v.AttackType == "WAF" && c.patchIDs[v.RuleID] {
		v.AttackType = "VirtualPatch"
		if v.RuleID == model.SensitiveFilePatchRule {
			v.AttackType = "Exposure"
		}
	}
	return v
}

func (limits bodyLimits) verdict(tx types.Transaction, in *types.Interruption, except func(string) bool, verify *fpVerifier, site model.Site, r *http.Request, body []byte) model.Verdict {
	if in.RuleID == 200006 {
		return argumentLimitError()
	}
	if in.Status == http.StatusRequestEntityTooLarge {
		size := model.BodySizeEvidence(r.ContentLength, 0)
		if body != nil {
			size = "请求体实测 " + model.BodyBytes(int64(len(body)))
		}
		reason := "Coraza 返回 413，具体限制未确认"
		if in.RuleID == 0 && !limits.inclusive && len(body) == limits.total {
			reason = "请求体总量达到默认拒绝阈值"
		}
		return limits.bodyRejection(reason, size)
	}
	var best, evaluator types.MatchedRule
	var specific bool
	var ids []int
	if in.Status == http.StatusBadRequest {
		verify = nil
	}
	// Direct denials can be absent from MatchedRules. Only explicitly listed CRS
	// detections are reviewable, never a virtual patch or protocol error.
	direct := in.RuleID/1000 != 949
	directExempt := direct && except != nil && except(strconv.Itoa(in.RuleID))
	if direct {
		switch in.RuleID {
		case 942100, 942190, 932236, 932250, 931130, 941320, 941210:
			if verify != nil && !directExempt {
				ids = append(ids, in.RuleID)
			}
		default:
			verify = nil
		}
	}
	for _, match := range tx.MatchedRules() {
		id := match.Rule().ID()
		if id/1000 == 949 {
			if id == in.RuleID {
				evaluator = match
			}
			continue
		}
		if id != in.RuleID && (id < 911000 || id >= 949000 || match.Message() == "") {
			continue
		}
		specific = true
		if except != nil && except(strconv.Itoa(id)) {
			continue
		}
		if verify != nil && id != in.RuleID {
			ids = append(ids, id)
		}
		// Prefer a direct denial, then the highest-severity contributing
		// detection, with original CRS order breaking ties.
		if best == nil || id == in.RuleID || match.Rule().Severity() < best.Rule().Severity() {
			best = match
		}
	}
	if len(ids) > 0 && (*verify)(site, r, ids) {
		return model.Verdict{}
	}
	if best == nil && (directExempt || !direct && specific) {
		return model.Verdict{}
	}
	if best == nil {
		best = evaluator
	}
	v := model.Verdict{Engine: "coraza", AttackType: "WAF", RuleID: strconv.Itoa(in.RuleID), RuleMsg: in.Data, Action: "block", StatusCode: in.Status}
	if best != nil {
		id := best.Rule().ID()
		v.RuleID, v.RuleMsg = strconv.Itoa(id), best.Message()
		if id == 200004 {
			v.AttackType = "SSTI"
		}
		if cat, ok := categories[id/1000]; ok {
			v.AttackType = cat.attack
		}
		if specific {
			if id == 921140 {
				// The capture itself is a control character. Never fall back
				// to logging the entire decoded header.
				v.MatchedPayload = "[redacted]"
			} else {
				v.MatchedPayload = payload(best, body)
			}
			if id == 921140 || id == 942230 {
				v.RuleMsg += matchDetails(tx, id, best.MatchedDatas())
			}
			// Libinjection may only supply a fingerprint. Record the variable
			// category, never copy a private argument name or its value to RuleMsg.
			if id == 942100 && len(best.MatchedDatas()) > 0 {
				v.RuleMsg += " · " + best.MatchedDatas()[0].Variable().Name()
			}
		}
	}
	return v
}

var externalDTD = regexp.MustCompile(
	`(?i)<!(?:DOCTYPE|ENTITY)\s+[^>]+\s(?:SYSTEM|PUBLIC\s+(?:"[^"]*"|'[^']*'))\s+["']\s*(?:(?:https?|ftp|file|php):)?//` +
		`|<(?:xsd?:(?:include|import)\s(?:[^<>]*\s)?(?:namespace|schemaLocation)|[^<>]*\sxsi:schemaLocation)\s*=\s*` +
		`(?:"(?:[^"<>]*\s)?|'(?:[^'<>]*\s)?)(?:(?:https?|ftp|file):)?//`)

var sensitive = regexp.MustCompile(`(?i)x[-_]origin[-_]verify|authorization|cookie|token|password|passwd|passphrase|secret|api[-_]?key|session|credential|csrf|signature|referer|\b(auth|pwd|key)\b`)

func payload(match types.MatchedRule, body []byte) string {
	// A narrow capture can omit the marker that makes a value private.
	// Inspect the complete match, including chained data, before choosing
	// the excerpt sent to the event log.
	var first types.MatchData
	var xml bool
	for _, data := range match.MatchedDatas() {
		source := data.Variable()
		if source == variables.RequestCookies || sensitive.MatchString(data.Key()) || sensitive.MatchString(data.Value()) {
			return "[redacted]"
		}
		xml = xml || source == variables.XML || source == variables.RequestXML
		if first == nil && data.Value() != "" {
			first = data
		}
	}
	if first == nil {
		return ""
	}
	// Coraza flattens XML element and attribute names to wildcard paths.
	// Check their original names in the captured bytes without consuming
	// the request replay reader or rescanning for every XML match.
	if xml && sensitive.Match(body) {
		return "[redacted]"
	}
	value := first.Value()
	// Libinjection supplies a fingerprint instead of a literal capture.
	if part := literalCapture(first); part != "" {
		return part
	}
	return value
}

func literalCapture(d types.MatchData) string {
	if raw, ok := strings.CutPrefix(d.Data(), "Matched Data: "); ok {
		if part, _, found := strings.Cut(raw, " found within "); found && part != "" && strings.Contains(d.Value(), part) {
			return part
		}
	}
	return ""
}
