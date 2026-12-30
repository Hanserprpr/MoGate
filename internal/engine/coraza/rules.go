package coraza

import (
	"fmt"
	"io/fs"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"weak"

	crs "github.com/corazawaf/coraza-coreruleset/v4"
	waf "github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/types"

	"mogate/internal/model"
)

// File selection is entirely internal. Subscriptions are restricted to
// validated inbound SecRule statements in patch.go.
var categories = map[int]struct{ group, attack string }{
	913: {"scanner", "Scanner"},
	920: {"protocol", "Protocol"},
	921: {"protocol", "Protocol"},
	930: {"lfi", "LFI"},
	931: {"rfi", "RFI"},
	932: {"rce", "RCE"},
	933: {"php", "PHP"},
	934: {"nodejs", "NodeJS"},
	941: {"xss", "XSS"},
	942: {"sqli", "SQLi"},
	944: {"java", "Java"},
}

type ruleFile struct {
	name, group string
	count       int
}

// Count numbered rules, including PL guards, once from the same embedded
// inbound files we compile. SecMarkers and chained clauses have no rule ID.
var catalog = sync.OnceValues(func() ([]ruleFile, error) {
	const prefix = "@owasp_crs/REQUEST-"
	files, err := fs.Glob(crs.FS, prefix+"*.conf")
	if err != nil || len(files) == 0 {
		return nil, fmt.Errorf("cannot enumerate embedded CRS files: %v", err)
	}
	id := regexp.MustCompile(`\bid:[0-9]{6}\b`)
	var result []ruleFile
	for _, file := range files {
		code, _, _ := strings.Cut(strings.TrimPrefix(file, prefix), "-")
		n, err := strconv.Atoi(code)
		if err != nil {
			return nil, err
		}
		data, err := fs.ReadFile(crs.FS, file)
		if err != nil {
			return nil, err
		}
		result = append(result, ruleFile{file, categories[n].group, len(id.FindAllIndex(data, -1))})
	}
	return result, nil
})

func GroupCounts(groups []model.CorazaGroup) []model.CorazaGroup {
	out := slices.Clone(groups)
	files, _ := catalog()
	for i := range out {
		out[i].RuleCount = 0
		for _, file := range files {
			if file.group == out[i].ID {
				out[i].RuleCount += file.count
			}
		}
	}
	return out
}

// Version derives both versions from the built executable.
var Version = sync.OnceValue(func() string {
	engine, rules := "v3", "v4"
	if build, ok := debug.ReadBuildInfo(); ok {
		for _, mod := range build.Deps {
			switch mod.Path {
			case "github.com/corazawaf/coraza/v3":
				engine = mod.Version
			case "github.com/corazawaf/coraza-coreruleset/v4":
				rules = mod.Version
			}
		}
	}
	return "Coraza " + engine + " + OWASP CRS " + rules
})

func (a *Adapter) RuleCount() int {
	if s := a.current.Load(); s != nil && s.rules != nil {
		return s.rules.count
	}
	return 0
}

// A bit per sorted group name gives the same fingerprint regardless of
// ordering, duplicate entries, labels and counters in either policy.
var groupBits = func() map[string]uint64 {
	var ids []string
	for _, c := range categories {
		ids = append(ids, c.group)
	}
	slices.Sort(ids)
	bits := make(map[string]uint64)
	for i, id := range slices.Compact(ids) {
		bits[id] = 1 << i
	}
	return bits
}()

// Limits are part of the compiled WAF identity. Zero selects the legacy limits.
type bodyLimits struct {
	total, nonFile int
	inclusive      bool
}

func defaultLimits() bodyLimits { return bodyLimits{total: maxBody, nonFile: maxNonFile} }

func limitsFor(c model.CRSOverride) (bodyLimits, error) {
	if c.BodyLimitKiB < 0 || c.BodyLimitKiB > 65536 || c.NonFileLimitKiB < 0 || c.NonFileLimitKiB > 65536 {
		return bodyLimits{}, fmt.Errorf("invalid crs_override body limits")
	}
	b := defaultLimits()
	if c.BodyLimitKiB != 0 {
		b.total = c.BodyLimitKiB << 10
		b.inclusive = true
		b.nonFile = min(b.total, maxNonFile)
	}
	if c.NonFileLimitKiB != 0 {
		b.nonFile = c.NonFileLimitKiB << 10
		b.inclusive = true
	}
	if b.nonFile > b.total {
		return bodyLimits{}, fmt.Errorf("invalid crs_override body limits")
	}
	return b, nil
}

type fingerprint struct {
	limits           bodyLimits
	patches          string
	level, threshold int
	disabled         uint64
}

func (f fingerprint) override(c model.CRSOverride) (fingerprint, error) {
	limits, err := limitsFor(c)
	if err != nil {
		return f, err
	}
	if c.Enabled {
		f.limits = limits
		f.level, f.threshold = c.ParanoiaLevel, c.AnomalyThreshold
	}
	for _, id := range c.DisabledGroups {
		bit := groupBits[id]
		if bit == 0 {
			return f, fmt.Errorf("unknown CRS disabled group %q", id)
		}
		if c.Enabled {
			f.disabled |= bit
		}
	}
	return f, nil
}

func ValidateOverride(c model.CRSOverride) error {
	if c.ParanoiaLevel < 0 || c.ParanoiaLevel > 4 || c.AnomalyThreshold < 0 ||
		c.Enabled && (c.ParanoiaLevel == 0 || c.AnomalyThreshold == 0) {
		return fmt.Errorf("invalid crs_override paranoia_level or anomaly_threshold")
	}
	_, err := (fingerprint{}).override(c)
	return err
}

const (
	maxBody    = 1 << 20
	maxNonFile = 128 << 10
	maxArgs    = 1000
	directives = `
SecRuleEngine On
SecRequestBodyAccess On
SecArgumentsLimit %d
SecRequestBodyLimit %d
SecRequestBodyNoFilesLimit %d
SecRequestBodyInMemoryLimit %d
SecRequestBodyLimitAction Reject
SecResponseBodyAccess Off
SecRule REQUEST_HEADERS:Content-Type "^application/(?:[a-z0-9.-]+[+])?json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_HEADERS:Content-Type "^(?:application/(?:soap[+])?|text/)xml" "id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule &ARGS "@gt %d" "id:200006,phase:2,t:none,log,deny,status:400,msg:'Request argument count exceeds limit (1000)'"
SecRule REQBODY_ERROR "!@eq 0" "id:200002,phase:2,t:none,log,deny,status:400,msg:'Failed to parse request body'"
SecRule MULTIPART_STRICT_ERROR "!@eq 0" "id:200003,phase:2,t:none,log,deny,status:400,msg:'Multipart request body failed strict validation'"
SecRule REQUEST_HEADERS:Content-Type "^text/plain(?:;|$)" "id:200005,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=RAW"
SecRule ARGS|REQUEST_BODY "@rx (?:\{\{\s*\d+\s*[*+\-/]\s*\d+\s*\}\}|[$#]\{\s*\d+\s*[*+\-/]\s*\d+\s*\})" "id:200004,phase:2,t:none,log,deny,status:403,msg:'Explicit template expression probe'"
Include @crs-setup.conf.example
SecAction "id:100001,phase:1,pass,nolog,t:none,setvar:'tx.allowed_methods=GET HEAD POST OPTIONS PUT PATCH DELETE',setvar:tx.blocking_paranoia_level=%d,setvar:tx.detection_paranoia_level=%d,setvar:tx.inbound_anomaly_score_threshold=%d"
`
)

// Active adapter snapshots hold strong references. The process-wide cache
// also coalesces concurrent builds across snapshots, without retaining CRS
// instances after the last site using a fingerprint is removed.
type compiled struct {
	limits bodyLimits
	// Body limits do not alter the CRS evidence used by JSON name review.
	// Check the effective ruleset so global and site exclusions both count.
	jsonNamesReview bool
	key             string
	waf             waf.WAF
	count           int
	// Direct callers can provide an exemption predicate without numeric IDs.
	// Cache the strings once, excluding the generic CRS score evaluators.
	ruleIDs  []string
	patchIDs map[string]bool
}

var cache = struct {
	sync.Mutex
	entries map[fingerprint]weak.Pointer[compiled]
}{entries: make(map[fingerprint]weak.Pointer[compiled])}

func compile(f fingerprint) (*compiled, error) {
	if f.limits.total == 0 {
		f.limits = defaultLimits()
	}
	if f.level < 1 || f.level > 4 || f.threshold < 1 {
		return nil, fmt.Errorf("invalid Coraza paranoia_level or anomaly_threshold")
	}
	cache.Lock()
	defer cache.Unlock()
	if hit := cache.entries[f].Value(); hit != nil {
		return hit, nil
	}
	for key, entry := range cache.entries {
		if entry.Value() == nil {
			delete(cache.entries, key)
		}
	}
	files, err := catalog()
	if err != nil {
		return nil, err
	}
	var text strings.Builder
	// Coraza 3.9 rejects writes >= SecRequestBodyLimit. The connector
	// enforces the inclusive byte limit first. Keep its disk spill threshold
	// independent of the maximum accepted JSON size.
	engineLimit := f.limits.total
	if f.limits.inclusive {
		engineLimit++ // Preserve old policies exactly unless a limit was selected.
	}
	fmt.Fprintf(&text, directives, maxArgs, engineLimit, f.limits.nonFile, min(maxNonFile, f.limits.total), maxArgs, f.level, f.level, f.threshold)
	text.WriteString(f.patches)
	for _, file := range files {
		if f.disabled&groupBits[file.group] == 0 {
			fmt.Fprintf(&text, "Include %s\n", file.name)
		}
	}
	key := text.String()
	// Count the actual numbered CRS rules accepted by the compiler. Do
	// not include our connector directives, SecMarkers or chained clauses.
	count := 0
	var ruleIDs []string
	cfg := waf.NewWAFConfig().WithRootFS(crs.FS).WithDirectives(key)
	instance, err := waf.NewWAF(experimental.WAFConfigWithRuleObserver(cfg, func(rule types.RuleMetadata) {
		if id := rule.ID(); id > 0 && id/1000 != 949 {
			ruleIDs = append(ruleIDs, strconv.Itoa(id))
		}
		if rule.ID() >= 900000 && rule.ID() < 1000000 {
			count++
		}
	}))
	if err != nil {
		return nil, fmt.Errorf("compile Coraza CRS: %w", err)
	}
	next := &compiled{limits: f.limits, key: key, waf: instance, count: count, ruleIDs: ruleIDs, patchIDs: compiledPatchIDs(f.patches),
		jsonNamesReview: f.level == 1 && f.threshold == 5 && f.disabled == 0}
	// Multiple adapters and in-flight requests may still reference the
	// previous generation after eviction. Release shared regex ownership
	// once the final reference to that generation disappears.
	if closer, ok := instance.(experimental.WAFCloser); ok {
		runtime.AddCleanup(next, func(w experimental.WAFCloser) { _ = w.Close() }, closer)
	}
	cache.entries[f] = weak.Make(next)
	return next, nil
}
