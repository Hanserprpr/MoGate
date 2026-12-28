package engine

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"mogate/internal/engine/challenge"
	"mogate/internal/model"
)

// TLSFingerprint is populated once by the TLS reader before HTTP dispatch.
// Never populate these fields from spoofable request headers.
type TLSFingerprint struct{ JA3, JA4 string }
type tlsKey struct{}

func WithTLSFingerprint(ctx context.Context, fp *TLSFingerprint) context.Context {
	return context.WithValue(ctx, tlsKey{}, fp)
}

func Fingerprint(r *http.Request) TLSFingerprint {
	if fp, ok := r.Context().Value(tlsKey{}).(*TLSFingerprint); ok {
		return *fp
	}
	return TLSFingerprint{}
}

type condition struct {
	model.Condition
	regex  *regexp.Regexp
	subnet netip.Prefix
}

type customRule struct {
	model.CustomRule
	tests []condition
}

type customDetector []customRule

func ValidateCustom(r model.CustomRule) error {
	_, err := compileRule(r)
	return err
}

func compileRule(r model.CustomRule) (customRule, error) {
	out := customRule{CustomRule: r}
	if len(r.ExcludedBindings) > 256 || len(r.ExcludedBindings) > 0 && (r.SiteID != "" && r.SiteID != "*" || strings.HasPrefix(r.ID, "whitelist-")) {
		return out, fmt.Errorf("仅全局自定义规则支持排除站点域名，最多 256 个")
	}
	for _, b := range r.ExcludedBindings {
		if b.SiteID == "" || b.SiteID == "*" || b.Domain == "" || len(b.Domain) > 253 || strings.Trim(b.Domain, "abcdefghijklmnopqrstuvwxyz0123456789.-") != "" {
			return out, fmt.Errorf("排除项必须指定站点和精确域名")
		}
	}
	if r.Logic != "AND" && r.Logic != "OR" {
		return out, fmt.Errorf("invalid custom rule logic %q", r.Logic)
	}
	switch r.Action {
	case "block", "challenge", "allow", "observe":
	default:
		return out, fmt.Errorf("invalid custom rule action %q", r.Action)
	}
	if r.StatusCode != 0 && (r.StatusCode < 400 || r.StatusCode >= 600) {
		return out, fmt.Errorf("invalid custom rule status_code")
	}
	if len(r.Conditions) == 0 {
		return out, fmt.Errorf("empty conditions")
	}
	hasRuleID := false
	for _, raw := range r.Conditions {
		c := condition{Condition: raw}
		c.Field = strings.ToLower(c.Field)
		c.Operator = strings.ToLower(c.Operator)
		switch c.Field {
		case "path":
			c.Field = "uri"
		case "user_agent", "user-agent":
			c.Field = "ua"
		case "header":
			if c.Key == "" {
				return out, fmt.Errorf("header condition requires key")
			}
		case "rule_id":
			hasRuleID = true
		case "uri", "ip", "method", "ua", "query", "body", "ja3", "ja4":
		default:
			return out, fmt.Errorf("invalid condition field %q", c.Field)
		}
		switch c.Operator {
		case "equals", "equal", "==":
			c.Operator = "eq"
		case "starts_with", "begins_with":
			c.Operator = "prefix"
		case "ends_with":
			c.Operator = "suffix"
		case "regex", "matches", "rx":
			c.Operator = "regex"
			re, err := regexp.Compile(c.Value)
			if err != nil {
				return out, err
			}
			c.regex = re
		case "ip_match", "cidr":
			c.Operator = "cidr"
			subnet, err := netip.ParsePrefix(c.Value)
			if err != nil {
				return out, err
			}
			c.subnet = subnet
		case "eq", "neq", "contains", "not_contains", "prefix", "suffix":
		default:
			return out, fmt.Errorf("invalid condition operator %q", c.Operator)
		}
		out.tests = append(out.tests, c)
	}
	if hasRuleID {
		if _, _, ok := out.exception(); !ok {
			return out, fmt.Errorf("rule_id requires a site-specific path exception")
		}
	}
	return out, nil
}

// Only exact, site-scoped path exceptions can suppress earlier detections.
// Ordinary allow rules retain their normal position after IP and CC checks.
func (r customRule) exception() (path string, rule ruleRef, ok bool) {
	if !strings.HasPrefix(r.ID, "whitelist-") || r.Action != "allow" || r.Logic != "AND" || r.SiteID == "" || r.SiteID == "*" {
		return
	}
	for _, c := range r.tests {
		if c.Operator != "eq" || c.Value == "" {
			return
		}
		switch {
		case c.Field == "uri" && path == "":
			path = c.Value
		case c.Field == "rule_id" && rule.id == "":
			rule = ruleRef{c.Key, c.Value}
		default:
			return
		}
	}
	return path, rule, strings.HasPrefix(path, "/")
}

func (s *snapshot) compileCustom(rules []model.CustomRule) (customDetector, error) {
	var out customDetector
	for _, raw := range rules {
		r, err := compileRule(raw)
		if err != nil {
			return nil, err
		}
		if !r.Enabled {
			continue
		}
		if path, id, ok := r.exception(); ok {
			key := route{r.SiteID, path}
			if s.exceptions[key] == nil {
				s.exceptions[key] = map[ruleRef]bool{}
			}
			s.exceptions[key][id] = true
			continue
		}
		out = append(out, r)
	}
	slices.SortStableFunc(out, func(a, b customRule) int {
		return cmp.Compare(a.Priority, b.Priority)
	})
	return out, nil
}

type bodyReader struct {
	io.Reader
	io.Closer
}
type readFailure struct{ err error }

func (e readFailure) Read([]byte) (int, error) { return 0, e.err }

type fields struct {
	r     *http.Request
	ip    string
	query url.Values
	body  string
	read  bool
}

func (f *fields) values(c condition) []string {
	switch c.Field {
	case "ja3":
		return []string{Fingerprint(f.r).JA3}
	case "ja4":
		return []string{Fingerprint(f.r).JA4}
	case "uri":
		return []string{f.r.URL.Path}
	case "ip":
		return []string{f.ip}
	case "method":
		return []string{f.r.Method}
	case "ua":
		return f.r.Header.Values("User-Agent")
	case "header":
		if strings.EqualFold(c.Key, "Host") {
			return []string{f.r.Host}
		}
		return f.r.Header.Values(c.Key)
	case "query":
		if c.Key == "" {
			return []string{f.r.URL.RawQuery}
		}
		if f.query == nil {
			f.query = f.r.URL.Query()
		}
		return f.query[c.Key]
	case "body":
		if !f.read && f.r.Body != nil {
			src := f.r.Body
			data, err := io.ReadAll(io.LimitReader(src, 16<<10))
			var tail io.Reader = src
			if err != nil {
				// Replaying a failed body as a clean EOF could turn a malformed
				// upload into a truncated, apparently successful upstream write.
				tail = readFailure{err}
			}
			f.body = string(data)
			f.r.Body = bodyReader{io.MultiReader(bytes.NewReader(data), tail), src}
			f.read = true
		}
		return []string{f.body}
	}
	return nil
}

func (c condition) matches(f *fields) bool {
	negative := c.Operator == "neq" || c.Operator == "not_contains"
	for _, v := range f.values(c) {
		var matched bool
		switch c.Operator {
		case "eq", "neq":
			matched = v == c.Value
		case "contains", "not_contains":
			matched = strings.Contains(v, c.Value)
		case "prefix":
			matched = strings.HasPrefix(v, c.Value)
		case "suffix":
			matched = strings.HasSuffix(v, c.Value)
		case "regex":
			matched = c.regex.MatchString(v)
		case "cidr":
			a, err := netip.ParseAddr(v)
			matched = err == nil && c.subnet.Contains(a.Unmap())
		}
		if matched {
			return !negative
		}
	}
	return negative
}

// Host alone is insufficient: a single-site listener can accept unknown hosts.
// Match the actual selected site, its explicit binding and the authority.
func (r customRule) excluded(site model.Site, req *http.Request) bool {
	if len(r.ExcludedBindings) == 0 {
		return false
	}
	host, port, explicit := strings.Cut(req.Host, ":")
	if explicit && port != strconv.Itoa(site.ListenPort) {
		return false
	}
	for _, b := range r.ExcludedBindings {
		if site.ID == b.SiteID && strings.EqualFold(host, b.Domain) && slices.Contains(site.Domains, b.Domain) {
			return true
		}
	}
	return false
}

func (d customDetector) Detect(site model.Site, req *http.Request, ip string, except func(string) bool) model.Verdict {
	f := fields{r: req, ip: ip}
	for _, r := range d {
		if r.SiteID != "" && r.SiteID != "*" && r.SiteID != site.ID || except != nil && except(r.ID) || r.excluded(site, req) {
			continue
		}
		matched := false
		for _, c := range r.tests {
			matched = c.matches(&f)
			if (r.Logic == "OR" && matched) || (r.Logic == "AND" && !matched) {
				break
			}
		}
		if !matched {
			continue
		}
		if r.Action == "challenge" && challenge.Passed(req, site, ip) {
			continue
		}
		status := r.StatusCode
		if status == 0 {
			status = 403
		}
		return model.Verdict{Engine: "custom", AttackType: "Custom", RuleID: r.ID, RuleMsg: r.Name, Action: r.Action, StatusCode: status}
	}
	return model.Verdict{}
}

// SecLang renders a preview only. The compiled Go predicates above are the
// source of truth; these strings are never executed or loaded as directives.
func SecLang(rule model.CustomRule) string {
	r, err := compileRule(rule)
	if err != nil {
		return ""
	}
	fields := map[string]string{"uri": "REQUEST_FILENAME", "ip": "REMOTE_ADDR", "method": "REQUEST_METHOD", "ua": "REQUEST_HEADERS:User-Agent", "header": "REQUEST_HEADERS", "query": "ARGS_GET", "body": "REQUEST_BODY", "rule_id": "MATCHED_RULE_ID", "ja3": "TX:JA3", "ja4": "TX:JA4"}
	ops := map[string]string{"eq": "@streq", "neq": "!@streq", "prefix": "@beginsWith", "suffix": "@endsWith", "regex": "@rx", "contains": "@contains", "not_contains": "!@contains", "cidr": "@ipMatch"}
	action := map[string]string{"block": "deny", "allow": "allow", "observe": "pass,log", "challenge": "deny"}[r.Action]
	if action == "deny" {
		code := r.StatusCode
		if code == 0 {
			code = 403
		}
		action += ",status:" + strconv.Itoa(code)
	}
	var lines []string
	for i, c := range r.tests {
		variable := fields[c.Field]
		if c.Field == "header" || c.Field == "query" && c.Key != "" {
			variable += ":" + c.Key
		}
		if c.Field == "query" && c.Key == "" {
			variable = "QUERY_STRING"
		}
		a := action
		if r.Logic == "AND" {
			if i > 0 {
				a = ""
			}
			if i+1 < len(r.tests) {
				a = strings.TrimPrefix(a+",chain", ",")
			}
		}
		lines = append(lines, fmt.Sprintf("SecRule %q %q %q", variable, ops[c.Operator]+" "+c.Value, a))
	}
	return strings.Join(lines, "\n")
}
