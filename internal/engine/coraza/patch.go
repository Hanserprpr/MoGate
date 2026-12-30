package coraza

import (
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3/types"
	"mogate/internal/model"
)

// Subscription data is untrusted. Only accept self-contained inbound denial
// rules. In particular, never pass Includes, file-backed operators, actions
// changing the rule engine, scripts, or continuation lines to the parser.
var ruleLine = regexp.MustCompile(`(?i)^SecRule[ \t]+([&!a-z0-9_:|.-]+)[ \t]+"([^"\r\n]+)"[ \t]+"([^"\r\n]+)"$`)
var safeAction = regexp.MustCompile(`(?i)^(?:id:[1-9][0-9]{0,8}|phase:[12]|deny|block|log|nolog|auditlog|noauditlog|status:[45][0-9]{2}|t:(?:none|lowercase|urlDecodeUni|urlDecode|htmlEntityDecode|removeNulls|normalizePath|compressWhitespace)|severity:'?[a-z0-9]+'?|(?:msg|tag):'[^'\\"]*')$`)
var safeOperator = regexp.MustCompile(`(?i)^!?@(?:rx|contains|streq|beginsWith|endsWith|pm|eq|gt|lt|ge|le|ipMatch|detectSQLi|detectXSS)(?:\s|$)`)

func PatchIDs(src string) ([]string, error) {
	if len(src) > 64<<10 {
		return nil, fmt.Errorf("patch exceeds 64 KiB")
	}
	var ids []string
	for raw := range strings.SplitSeq(src, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := ruleLine.FindStringSubmatch(line)
		if m == nil || strings.ContainsAny(line, "\x00\r") || strings.HasSuffix(m[2], "\\") || len(line) > 8192 {
			return nil, fmt.Errorf("expected a single-line SecRule with quoted operator and actions")
		}
		op := strings.TrimSpace(m[2])
		if strings.Contains(op, "@") && !safeOperator.MatchString(op) {
			return nil, fmt.Errorf("unsupported patch operator")
		}
		id := ""
		deny := false
		for a := range strings.SplitSeq(m[3], ",") {
			a = strings.TrimSpace(a)
			if !safeAction.MatchString(a) {
				return nil, fmt.Errorf("unsupported patch action")
			}
			a = strings.ToLower(a)
			if strings.HasPrefix(a, "id:") {
				if id != "" {
					return nil, fmt.Errorf("duplicate patch rule id")
				}
				id = a[3:]
			}
			deny = deny || a == "deny" || a == "block"
		}
		if id == "" || !deny {
			return nil, fmt.Errorf("patch requires id and deny or block")
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 || len(ids) > 64 {
		return nil, fmt.Errorf("expected 1-64 patch rules")
	}
	return ids, nil
}

func patchRules(patches []model.VirtualPatch) (string, error) {
	var b strings.Builder
	seen := map[string]bool{}
	total := 0
	for _, p := range patches {
		total += len(p.SecLang)
		if total > 512<<10 || len(patches) > 128 {
			return "", fmt.Errorf("patch policy too large")
		}
		ids, err := PatchIDs(p.SecLang)
		if err != nil {
			return "", err
		}
		for _, id := range ids {
			if seen[id] {
				return "", fmt.Errorf("duplicate patch rule id %s", id)
			}
			seen[id] = true
		}
		if p.Enabled {
			for line := range strings.SplitSeq(p.SecLang, "\n") {
				line = strings.TrimSpace(line)
				if line != "" && !strings.HasPrefix(line, "#") {
					b.WriteString(line)
					b.WriteByte('\n')
				}
			}
		}
	}
	return b.String(), nil
}

// compiledPatchIDs reads the output of patchRules, which holds one valid rule per line.
func compiledPatchIDs(rules string) map[string]bool {
	out := map[string]bool{}
	for line := range strings.SplitSeq(rules, "\n") {
		if ids, err := PatchIDs(line); err == nil {
			out[ids[0]] = true
		}
	}
	return out
}

// Validate even a disabled subscription against the embedded rules before saving.
func ValidatePatches(patches []model.VirtualPatch) error {
	all := make([]model.VirtualPatch, len(patches))
	copy(all, patches)
	for i := range all {
		all[i].Enabled = true
	}
	rules, err := patchRules(all)
	if err != nil {
		return err
	}
	_, err = compile(fingerprint{level: 1, threshold: 5, patches: rules})
	return err
}

func (s *state) applyPresets(tx types.Transaction, siteID, urlPath string) bool {
	if len(s.presets) == 0 {
		return false
	}
	applied := false
	clean := path.Clean(urlPath)
	for _, p := range s.presets {
		if p.SiteID != "" && siteID != p.SiteID {
			continue
		}
		for _, scope := range p.Paths {
			if clean == strings.TrimSuffix(scope, "/") || strings.HasSuffix(scope, "/") && strings.HasPrefix(clean, scope) {
				// Coraza exposes this on its concrete transaction. Fail closed if a
				// future connector no longer supports transaction-local exclusions.
				if remover, ok := tx.(interface{ RemoveRuleByID(int) }); ok {
					for _, raw := range p.ExcludedRules {
						if id, err := strconv.Atoi(raw); err == nil {
							remover.RemoveRuleByID(id)
							applied = true
						}
					}
				}
				break
			}
		}
	}
	return applied
}
