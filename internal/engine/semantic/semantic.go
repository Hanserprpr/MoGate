// Package semantic inspects request fields for SQL, HTML and shell structures.
package semantic

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"

	"mogate/internal/engine/bodyinspect"
	"mogate/internal/model"
)

type state struct{ config model.SemanticConfig }
type Adapter struct{ current atomic.Pointer[state] }

func New() *Adapter {
	a := &Adapter{}
	a.current.Store(&state{model.DefaultSemanticConfig()})
	return a
}
func Version() string            { return "3.0.0-ast" }
func (*Adapter) Version() string { return Version() }
func Validate(c model.SemanticConfig) error {
	if c.Mode != "" && c.Mode != "observe" && c.Mode != "block" {
		return fmt.Errorf("invalid semantic mode %q", c.Mode)
	}
	if c.Threshold < 0 || c.Threshold > 100 {
		return fmt.Errorf("invalid semantic threshold %d", c.Threshold)
	}
	return nil
}
func (*Adapter) Validate(c model.SemanticConfig) error { return Validate(c) }
func (a *Adapter) Reload(c model.SemanticConfig) error {
	if err := Validate(c); err != nil {
		return err
	}
	if c == (model.SemanticConfig{}) {
		c = model.DefaultSemanticConfig()
	}
	if c.Mode == "" {
		c.Mode = "block"
	}
	if c.Threshold == 0 {
		c.Threshold = 60
	}
	a.current.Store(&state{c})
	return nil
}
func (a *Adapter) Config() model.SemanticConfig {
	if s := a.current.Load(); s != nil {
		return s.config
	}
	return model.SemanticConfig{}
}

type Finding struct {
	AttackType, RuleID, RuleMsg, MatchedPayload string
	Score                                       int
}
type scan struct {
	cfg                    model.SemanticConfig
	except                 func(string) bool
	best                   Finding
	location, name         string
	redact                 bool
	private                bool
	editor                 editorKind
	explained              bool
	signals                int
	onBody, multipleBodies bool
	xmlEnvelope            bool
	mathText, mathFolded   string
	questionText           string
	questionFolded         string
}

func (s *scan) hit(kind, id, msg, v string, score int) {
	// Only a second, complete scan of a verified math document can set
	// mathText. Other detections in the very same field still count.
	if s.mathText != "" && id == "sem-cmdi-subshell" && s.location == "json" && (v == s.mathText || v == s.mathFolded) {
		return
	}
	// Count evidence before thresholds, exceptions and best-score ranking.
	// A second finding, even below threshold, precludes a single-hit proof.
	s.signals++
	if score >= s.cfg.Threshold && score > s.best.Score && (s.except == nil || !s.except(id)) {
		if s.editor != noEditor && s.editor.explains(id) {
			s.explained = true
			return
		}
		s.best = Finding{kind, id, msg, v, score}
		// Keep the original for in-scan comparisons (e.g. RFI vs SSRF).
		// The protocol NUL check can report a query value without its key.
		s.redact = s.private || s.location == "cookie" || sensitiveText(s.name) || id == "sem-proto-null"
		switch s.location {
		case "query", "form", "path", "json", "upload":
			s.redact = s.redact || sensitiveText(v)
		}
	}
}

// Index literals by their first folded ASCII byte so common words need
// neither a lowercase copy nor a full regexp scan. Keep probes recognized
// by extra (including bare filenames and serialized objects) on the slow path.
var tokenProbes = [128][]string{
	'/': {"/etc/", "/proc/", "/bin/", "/usr/"},
	'.': {".env", ".git", ".action", ".ht", ".svn"},
	'a': {"actuator", "aced0005"},
	'b': {"boot.ini"},
	'c': {"classloader", "child_process"},
	'f': {"freemarker.template.utility."},
	'i': {"id_rsa"},
	'j': {"java.", "javax."},
	'm': {"meta-inf/"},
	'o': {"org.springframework."},
	'p': {"php", "passwd"},
	'r': {"ro0ab"},
	's': {"shadow"},
	'w': {"win.ini", "web.xml"},
}

// Keep transport tokens cheap without hiding path probes or template names.
// Base64 recognition happens independently in extract.
func simpleToken(v string) bool {
	for i := 0; i < len(v); i++ {
		c := v[i]
		if digit(c) || c == '-' {
			continue
		}
		if c == ':' {
			if i == 0 || !digit(v[0]) {
				return false
			}
			ap, err := netip.ParseAddrPort(v)
			return err == nil && ap.Addr().Is4()
		}
		if !alpha(c) && c != '_' && c != '.' && c != '/' {
			return false
		}
		if (c == '/' || c == '.' || c == '_') && i > 0 && v[i-1] == c {
			return false
		}
		for _, probe := range tokenProbes[c|0x20] {
			if foldPrefix(v[i:], probe) {
				return false
			}
		}
	}
	return true
}

func foldPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// Only bypass complex punctuation for known transport values. Never
// exempt an entire header or accept arbitrary parameters after a semicolon.
func inertHeader(name, v string) bool {
	switch name {
	case "Content-Type":
		media, param, ok := strings.Cut(v, ";")
		return ok && strings.EqualFold(strings.TrimSpace(param), "charset=utf-8") && commonMedia(strings.TrimSpace(media))
	case "Accept", "Accept-Encoding":
		for item := range strings.SplitSeq(v, ",") {
			token, weight, weighted := strings.Cut(item, ";")
			if weighted && !qualityWeight.MatchString(strings.TrimSpace(weight)) {
				return false
			}
			token = strings.TrimSpace(token)
			if name == "Accept" {
				if token != "*/*" && !commonMedia(token) {
					return false
				}
			} else {
				switch token {
				case "gzip", "deflate", "br", "zstd", "identity", "*":
				default:
					return false
				}
			}
		}
		return true
	}
	return false
}

var qualityWeight = regexp.MustCompile(`^q=(?:0(?:\.[0-9]{1,3})?|1(?:\.0{1,3})?)$`)

func commonMedia(v string) bool {
	switch v {
	case "application/json", "application/xml", "application/xhtml+xml", "text/html", "text/plain", "text/css", "image/avif", "image/webp", "image/apng", "image/svg+xml", "image/*":
		return true
	}
	return false
}

func (s *scan) inspect(v string) {
	if !s.cfg.Enabled || simpleToken(v) {
		return
	}
	s.inspectView(v)
	if clean := stripZeroWidth(v); clean != v {
		s.inspectView(clean)
	}
}
func (s *scan) inspectView(v string) {
	if s.cfg.SQLi {
		s.sql(v)
	}
	if s.cfg.XSS {
		s.xss(v)
	}
	// In a verified single-node editor envelope, a closing '>' can
	// fabricate process substitution at the text boundary. The XML text
	// itself always goes through the complete shell detector separately.
	if s.cfg.CmdI {
		if s.xmlEnvelope && (s.editor == sqlEditor || s.editor == templateEditor) {
			s.explained = true
		} else {
			s.shell(v)
		}
	}
	// On equal scores, keep an explicit command ahead of its file argument.
	s.extra(v)
}
func (a *Adapter) Detect(site model.Site, r *http.Request, _ string, except func(string) bool) model.Verdict {
	// Replaying an invalid binding is part of the same inspection. A
	// concurrent reload must take effect only on the next request.
	return detect(a.Config(), site, r, except, site.SemanticEditors)
}

func detect(cfg model.SemanticConfig, site model.Site, r *http.Request, except func(string) bool, bindings []model.SemanticEditor) model.Verdict {
	s := scan{cfg: cfg, except: except}
	if !s.cfg.Enabled || !site.Engines.Semantic {
		return model.Verdict{}
	}
	standalone := !site.Engines.Coraza
	enforce := func(id string) bool { return standalone && (except == nil || !except(id)) }
	if r != nil && site.CRSOverride.Enabled && site.CRSOverride.BodyLimitKiB > 1024 && (enforce("sem-body-limit") || !standalone) {
		var buf bodyinspect.Buffer
		defer buf.Finish(r)
		var v model.Verdict
		r, v = s.upload(site, r, &buf)
		if v.Action != "" {
			return v
		}
	}
	if r != nil && standalone {
		if r.ContentLength > int64(inspectionLimit(r)) && enforce("sem-body-limit") {
			msg := model.BodyLimitMessage("语义引擎请求体总量超限", r.ContentLength, 0, maxBody)
			return s.protocolVerdict("sem-body-limit", msg, http.StatusRequestEntityTooLarge)
		}
		// Standalone pure-semantic mode: cover scanner UAs, Next.js header bypass,
		// and sensitive exposure paths normally managed by Coraza rule groups & patches.
		if ua := r.Header.Get("User-Agent"); ua != "" && scannerToken.MatchString(ua) {
			s.hit("Scanner", "sem-scanner-ua", "Security scanner user-agent", ua, 90)
		}
		if v := r.Header.Get("X-Middleware-Subrequest"); v != "" {
			s.hit("CVE", "sem-cve-nextjs", "Next.js middleware subrequest bypass header", v, 95)
		}
		s.location = "path"
		if r.URL != nil && isSensitivePath(r.URL.Path) {
			s.hit("Exposure", "sem-sensitive-path", "Sensitive configuration or administration path", r.URL.Path, 95)
		}
		s.protocol(r)
	}
	editors := requestEditors(r, bindings)
	status := s.inspectFields(r, standalone, enforce("sem-proto-args-limit"), editors)
	if status.tooManyArgs {
		return s.protocolVerdict("sem-proto-args-limit", "Request argument count exceeds limit (1000)", http.StatusBadRequest)
	}
	// A later duplicate, truncated input or ambiguous carrier invalidates
	// earlier evidence. Replay the unchanged request with normal protections.
	if s.explained && (!status.complete || editors.invalid) {
		return detect(cfg, site, r, except, nil)
	}
	b := s.best
	if b.RuleID == "sem-sqli-tautology" && except == nil && status.complete && !s.redact &&
		(site.Mode == "" || site.Mode == "protect") && !site.MergedPlain && len(site.SemanticEditors) == 0 &&
		cfg.Mode == "block" && cfg.SQLi && cfg.XSS && cfg.CmdI && reviewBooleanQuestion(r, b.MatchedPayload, standalone) {
		return model.Verdict{}
	}
	if standalone && b.RuleID == "sem-cmdi-subshell" && except == nil && status.complete && !s.redact &&
		(site.Mode == "" || site.Mode == "protect") && !site.MergedPlain && len(site.SemanticEditors) == 0 &&
		cfg.Mode == "block" && cfg.SQLi && cfg.XSS && cfg.CmdI && reviewMath(r, nil, "", b.MatchedPayload) {
		return model.Verdict{}
	}
	if (b.RuleID == "sem-sqli-select" || b.RuleID == "sem-sqli-case" || b.RuleID == "sem-sqli-subquery" || b.RuleID == "sem-ssti") &&
		(site.Mode == "" || site.Mode == "protect") &&
		len(site.SemanticEditors) == 0 && s.cfg.Mode == "block" && (s.except != nil || !s.multipleBodies) {
		value, candidate := b.MatchedPayload, status.complete && !s.redact
		if !status.complete && s.redact {
			value, candidate = documentXML(r, value)
		}
		if candidate && reviewDocument(r, b.RuleID, value, documentTarget{}, nil, &s) {
			return model.Verdict{}
		}
	}
	if b.RuleID == "sem-proto-content-type" && status.bodyMalformed {
		// Preserve the existing header rule and its exception scope.
		return s.protocolVerdict(b.RuleID, b.RuleMsg, http.StatusBadRequest)
	}
	if b.Score == 0 {
		// Truncated or encoded bytes cannot independently establish a parse
		// error. An exception for their own rule must not trigger a second one.
		switch {
		case status.bodyTooLarge && enforce("sem-body-limit"):
			msg := model.BodyLimitMessage("语义引擎请求体总量超限", r.ContentLength, maxBody+1, maxBody)
			return s.protocolVerdict("sem-body-limit", msg, http.StatusRequestEntityTooLarge)
		case status.bodyCompressed && enforce("sem-body-encoding"):
			return s.protocolVerdict("sem-body-encoding", "Unsupported request body encoding", http.StatusUnsupportedMediaType)
		case !status.bodyTooLarge && (status.bodyReadErr || status.bodyMalformed && !status.bodyCompressed) && enforce("sem-body-malformed"):
			return s.protocolVerdict("sem-body-malformed", "Malformed or unreadable request body", http.StatusBadRequest)
		}
		return model.Verdict{}
	}
	if s.redact {
		b.MatchedPayload = "[redacted]"
	}
	return model.Verdict{Engine: "semantic", AttackType: b.AttackType, RuleID: b.RuleID, RuleMsg: b.RuleMsg, MatchedPayload: b.MatchedPayload, Action: s.cfg.Mode, StatusCode: http.StatusForbidden, Score: float64(b.Score) / 100}
}

// Both ordinary inspection and the stricter document review inspect every
// field through the same detectors, including secondary decoding views.
func (s *scan) inspectFields(r *http.Request, standalone, limitArgs bool, editors *editorScope) extractStatus {
	return extractWithEditors(r, s.fieldVisitor(standalone), limitArgs, editors)
}

// Embedded JSON fields must go through the same detectors as ordinary fields.
func (s *scan) fieldVisitor(standalone bool) func(field) {
	return func(f field) {
		if s.best.Score >= 95 {
			return
		}
		s.location, s.name, s.private = f.Location, f.Name, f.private
		// Standalone protocol inspection already owns request-path dot
		// segments, including its own rule exception.
		if (!standalone || f.Location != "path") && pathViolation(f) {
			s.hit("LFI", "sem-lfi", "Path escapes its root or uses an absolute upload name", f.Value, 90)
		}
		if f.base64Decoded {
			decoded := *s
			decoded.cfg.Threshold = max(decoded.cfg.Threshold, 85)
			decoded.inspect(f.Value)
			switch f.Location {
			case "query", "form", "json", "upload", "xml":
				decoded.inspectURL(f)
			}
			s.best, s.redact, s.signals = decoded.best, decoded.redact, decoded.signals
			return
		}
		if f.Location != "json" {
			s.inspect(f.Name)
		}
		if f.Location == "header" && inertHeader(f.Name, f.Value) {
			return
		}
		s.editor, s.xmlEnvelope = f.editor, f.xmlEnvelope
		before := s.signals
		s.inspect(f.Value)
		if before != s.signals && f.canonical && !f.xmlEnvelope &&
			(f.Location == "form" || f.Location == "json") {
			if s.onBody {
				// Two different canonical fields cannot both be the one
				// document. Repeating even the same value invalidates it.
				s.multipleBodies = true
			} else if before == 0 && s.signals == 1 && s.best.MatchedPayload == f.Value {
				s.onBody = true
			}
		}
		s.editor, s.xmlEnvelope = noEditor, false
		switch f.Location {
		case "xml":
			s.inspectURL(f)
		case "query", "form", "json", "upload":
			// The extractor emits JSON property names separately, including
			// properties whose values are numbers, null or empty containers.
			key := f.Name
			if f.Location == "json" && !f.canonical && key == "" {
				key = f.Value
			}
			if strings.Contains(key, "$") && mongoKey.MatchString(key) {
				s.hit("NoSQLi", "sem-nosqli-op", "MongoDB query operator in parameter key", key, 90)
			}
			if !f.canonical {
				return
			}
			s.inspectURL(f)
		}
	}
}

func (s *scan) protocolVerdict(id, msg string, code int) model.Verdict {
	return model.Verdict{Engine: "semantic", AttackType: "Protocol", RuleID: id, RuleMsg: msg, Action: s.cfg.Mode, StatusCode: code, Score: .95}
}

func (s *scan) inspectURL(f field) {
	v := strings.TrimSpace(f.Value)
	// Preserve an existing RFI verdict for the same authority. If
	// RFI was excluded or below threshold, SSRF still applies.
	if strings.Contains(v, "://") && isSSRFTarget(v) && !(s.best.RuleID == "sem-rfi" && s.best.MatchedPayload == f.Value) {
		s.hit("SSRF", "sem-ssrf-internal", "Internal or metadata endpoint SSRF target", f.Value, 92)
	}
	if len(v) >= 2 && (v[0] == '/' || v[0] == '\\' || v[0] == 'h' || v[0] == 'H') && isRedirectParam(f.Name) && redirectEvasion(v) {
		s.hit("OpenRedirect", "sem-open-redirect", "External or obfuscated open redirect target", f.Value, 88)
	}
}

// A missing match location cannot justify ignoring another field. Check every
// value, allowing only inert routing/transport metadata alongside the proof.
func (a *Adapter) VerifyCorazaFP(r *http.Request, ids []int) bool {
	return a.verifyCorazaFP(r, ids, field{})
}

func (a *Adapter) verifyCorazaFP(r *http.Request, ids []int, text field) bool {
	c := a.Config()
	if !c.Enabled || !c.VerifyCorazaFP || len(ids) == 0 {
		return false
	}
	var sql, union, cmd, remote, tags, script bool
	for _, id := range ids {
		switch id {
		case 920350:
			// Numeric IP Host header warning (+3) is non-blocking on its own;
			// allow reviewing the paired noisy detection without clearing 920350 alone.
		case 942100:
			sql = true
		case 942190:
			sql, union = true, true
		case 941210:
			script = true
		case 932236, 932250:
			cmd = true
		case 931130:
			remote = true
		case 941320:
			tags = true
		default:
			return false
		}
	}
	if !sql && !cmd && !remote && !tags && !script {
		return false
	}
	full := model.DefaultSemanticConfig()
	full.Threshold = min(c.Threshold, 50)
	s := scan{cfg: full}
	safe := true
	bound := text.Location == ""
	if !bound {
		s.protocol(r)
	}
	var payload, urlProof, tagProof, unionProof, scriptProof bool
	complete := extract(r, func(f field) {
		// Extraction must finish for body replay. Once any field vetoes
		// this review, later fields cannot restore its eligibility.
		if !safe {
			return
		}
		v := f.Value
		if f.Location != "json" {
			s.inspect(f.Name)
		}
		s.inspect(v)
		if (f.canonical && suspicious(v)) || (!f.canonical && suspiciousRaw(v)) || s.best.Score != 0 || (f.Location != "json" && (!simpleKey.MatchString(f.Name) || suspicious(f.Name))) {
			safe = false
		}
		if !safe || !f.canonical || f.base64Decoded {
			return
		}
		if f.Location == "header" && scannerToken.MatchString(v) {
			safe = false
			return
		}
		if script {
			if !VerifySafe941210(v) {
				safe = false
				return
			}
			scriptProof = scriptProof || scriptScheme(v)
		}
		if union && VerifySafe942190(v) {
			unionProof = true
		}
		// An adjacent URL must also be safe when reviewing formatting tags.
		if (remote || tags) && strings.Contains(v, "://") {
			if !VerifySafe931130(v) {
				safe = false
				return
			}
			urlProof = true
		}
		if tags && strings.ContainsAny(v, "<>") {
			if !VerifySafe941320(v) {
				safe = false
				return
			}
			tagProof = tagProof || strings.Contains(v, "<")
		}
		if !sql && !cmd {
			return
		}
		if f.Location == "path" && route.MatchString(v) || f.Location == "header" && transportHeader(f.Name, v) {
			return
		}
		// A contact address is transport metadata, never the evidence for
		// clearing a match. Require the original header, not a decoded view.
		if len(ids) == 1 && ids[0] == 942100 && f.Location == "header" && f.Name == "From" && obfuscatedFrom(r, v) {
			return
		}
		// Only the independently bound canonical argument may use the
		// Unicode proof. All alternate views and other fields retain vetoes.
		if text.Location != "" && f.Location == text.Location && f.Name == text.Name && v == text.Value {
			safe = !bound
			bound, payload = true, true
			return
		}
		if sql && !VerifySafe942100(v) || cmd && !VerifySafe932236(f.Name, v) {
			safe = false
			return
		}
		payload = payload || f.Location != "header"
	})
	if !bound || text.Location != "" && s.signals != 0 {
		return false
	}
	return complete && safe && (!script || scriptProof) && (!union || unionProof) && (!sql && !cmd || payload) && (!remote || urlProof) && (!tags || tagProof)
}

var scannerToken = regexp.MustCompile(`(?i)\b(?:sqlmap|nikto|nuclei|dirbuster|acunetix|masscan|nmap|nessus|zgrab|wpscan|openvas|w3af|gobuster|ffuf|feroxbuster|hydra|havij|appscan|netsparker|burpcollaborator|arachni|skipfish|paros|webinspect|` +
	`whatweb|grabber|fimap|pangolin|sqlsus|absinthe|bsqlbf|medusa|grendel-scan|morfeus|zmeu|jorgee|dirsearch|wfuzz|commix|xsstrike|dalfox|joomscan|droopescan|cmsmap|vega|owasp zap|zaproxy|qualys|metasploit|pmafind|blackwidow|cgichk|webshag|dirb)\b`)

// Directory names match at a segment boundary, including all descendants.
var sensitivePath = regexp.MustCompile(`(?i)^(?:` +
	`\.env(?:\.[^/]+)?|\.git|\.svn|\.hg|\.bzr|\.htaccess|\.htpasswd|\.ds_store|\.(?:bash|zsh)_history|\.ssh/(?:id_dsa|authorized_keys|known_hosts|config)|\.aws/credentials|\.docker/config\.json|\.npmrc|\.pypirc|\.netrc|\.kube/config|` +
	`phpinfo\.php|info\.php|wp-config\.php(?:\.(?:bak|old|orig|save|swp|txt|~)|~)?|configuration\.php(?:\.bak)?|localsettings\.php|config\.php\.(?:bak|old|swp)|web\.config(?:\.bak)?|settings\.py|(?:database|secrets)\.yml|application\.(?:properties|ya?ml)|docker-compose\.ya?ml|dockerfile|composer\.lock|` +
	`server-status|server-info|elmah\.axd|trace\.axd|actuator/(?:env|heapdump|threaddump|mappings|beans|gateway|jolokia|loggers|configprops|scheduledtasks|shutdown)|jolokia|jmx-console|web-console|invoker/(?:jmxinvokerservlet|ebjinvokerservlet|ejbinvokerservlet|readonly)|manager/(?:html|status|text)|host-manager/html|phpmyadmin|pma|adminer(?:\.php)?|solr/admin|setup/setupadministrator\.action|web-inf/web\.xml|meta-inf/manifest\.mf|` +
	`backup\.(?:sql|zip|tar\.gz|tgz|bak)|(?:dump|db|database)\.sql|id_rsa|id_ed25519|etc/(?:shadow|passwd)|(?:shadow|passwd)\.bak)(?:$|/)`)

func isSensitivePath(path string) bool {
	clean, _, _ := strings.Cut(decode(path), "\x00")
	return sensitiveSegment(clean) || clean != path && sensitiveSegment(path)
}

// Only segment starts can match. Keep the remainder intact for rules
// spanning several segments and let the regexp check the end boundary.
func sensitiveSegment(path string) bool {
	for len(path) >= 3 {
		if path[0] != '/' && sensitivePath.MatchString(path) {
			return true
		}
		_, rest, ok := strings.Cut(path, "/")
		if !ok {
			return false
		}
		path = rest
	}
	return false
}

var mongoKey = regexp.MustCompile(`(?:^|\[)\$(?:ne|gte?|lte?|in|nin|eq|exists|regex|where|expr|elemMatch|or|and|nor|not|function|accumulator)(?:$|\]|\[)`)
var browserValue = regexp.MustCompile(`^[a-zA-Z0-9 ._+,:/()=*;"?-]+$`)

// Some HTTP clients spell the mailbox separator as "(at)". Apply the
// existing address checks without accepting arbitrary parenthesized text.
func obfuscatedFrom(r *http.Request, value string) bool {
	values := r.Header.Values("From")
	if len(values) != 1 || values[0] != value || len(value) > 64+4+253 || strings.ContainsAny(value, "@ \t\r\n%&") {
		return false
	}
	local, rest, ok := strings.Cut(value, "(")
	if !ok || len(rest) < 3 || !strings.EqualFold(rest[:3], "at)") || sqlCallCandidate(strings.ToUpper(local)) {
		return false
	}
	return VerifySafe942100(local + "@" + rest[3:])
}

// Only allow transport punctuation in known headers. In particular, a
// semicolon in a browser version or quality weight isn't a SQL delimiter.
func transportHeader(name, v string) bool {
	switch strings.ToLower(name) {
	case "origin", "referer":
		return VerifySafe931130(v) || v == "null"
	case "content-type":
		return mediaHeader.MatchString(v)
	case "accept":
		v = strings.ReplaceAll(v, "/*", "/any")
	case "host", "content-length", "accept-encoding", "accept-language", "connection", "cache-control", "pragma", "user-agent",
		"upgrade-insecure-requests", "sec-fetch-mode", "sec-fetch-site", "sec-fetch-dest", "sec-fetch-user",
		"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform":
	default:
		return false
	}
	return browserValue.MatchString(v) && !sqlUnsafe.MatchString(strings.ReplaceAll(v, ";", " "))
}

// Legacy IPv4 syntax gives each leading part one byte and the last
// part all remaining bytes. ParseUint enforces both bounds without wrap.
func legacyIPv4(host string) (netip.Addr, bool) {
	var n uint32
	bits := 32
	for {
		part, tail, more := strings.Cut(host, ".")
		width := bits
		if more {
			if bits <= 8 {
				return netip.Addr{}, false
			}
			width = 8
		}
		base := 10
		if foldPrefix(part, "0x") {
			base = 16
			part = part[2:]
		} else if strings.HasPrefix(part, "0") {
			base = 8
		}
		x, err := strconv.ParseUint(part, base, width)
		if err != nil {
			return netip.Addr{}, false
		}
		bits -= width
		n |= uint32(x) << bits
		if !more {
			break
		}
		host = tail
	}
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}), true
}

func isSSRFTarget(v string) bool {
	// Parse just the authority. An invalid escape later in the path must
	// not conceal the destination, and fragments cannot change it.
	_, rest, ok := strings.Cut(v, "://")
	if !ok {
		return false
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		v = v[:len(v)-len(rest)+i]
	}
	u, err := url.Parse(v)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	switch host {
	case "localhost", "metadata.goog", "instance-data":
		return true
	}
	if strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		ip, ok = legacyIPv4(host)
		if !ok {
			return false
		}
	}
	return classifyIP(ip) == internalTarget
}

func isRedirectParam(name string) bool {
	switch strings.ToLower(name) {
	case "url", "next", "redirect", "redirect_uri", "redirect_url", "return", "return_to", "return_url", "goto", "target", "dest", "destination", "continue", "callback", "redir", "forward", "out", "r", "u", "to", "link", "ref":
		return true
	}
	return false
}

func redirectEvasion(v string) bool {
	scheme := true
	switch {
	case foldPrefix(v, "https:"):
		v = v[6:]
	case foldPrefix(v, "http:"):
		v = v[5:]
	default:
		scheme = false
	}
	plain := scheme && strings.HasPrefix(v, "//")
	if len(v) >= 2 && (v[0] == '/' || v[0] == '\\') && (v[1] == '/' || v[1] == '\\') {
		v = v[2:]
	} else if !scheme {
		return false
	}
	if i := strings.IndexAny(v, "/\\?#"); i >= 0 {
		v = v[:i]
	}
	if v == "" || plain && !strings.Contains(v, "@") {
		return false
	}
	u, err := url.Parse("//" + v)
	if err != nil || plain && u.User == nil {
		return false
	}
	host := strings.TrimSuffix(u.Hostname(), ".")
	if domain.MatchString(host) {
		return true
	}
	_, err = netip.ParseAddr(host)
	return err == nil
}
