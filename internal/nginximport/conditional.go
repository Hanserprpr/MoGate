package nginximport

import (
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"

	"mogate/internal/model"
)

var setName = regexp.MustCompile(`^\$[a-z][a-z0-9_]{0,47}$`)

var templateToken = regexp.MustCompile(model.TemplateTokenPattern)

// A sibling location may use its own numbered captures even when the server
// sets unrelated variables. Preserve its original redirect and capture scope.
func (v *content) usesAssignment(template string) bool {
	if len(v.assigned) == 0 {
		return false
	}
	for _, token := range templateToken.FindAllString(template, -1) {
		if v.assigned[strings.Trim(token[1:], "{}")] {
			return true
		}
	}
	return false
}

func assignment(d directive) (model.RewriteAssignment, bool) {
	if d.name != "set" || len(d.args) != 2 || d.body != nil || !setName.MatchString(d.arg(0)) {
		return model.RewriteAssignment{}, false
	}
	return model.RewriteAssignment{Name: d.arg(0)[1:], Value: d.arg(1)}, true
}

// An anchored prefix can be split from a trailing negative lookahead only
// when it cannot backtrack to a different end position. Keep RE2 throughout.
// Allow fixed-width atoms and literal alternatives with disjoint initials.
func uniquePrefix(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpBeginText, syntax.OpLiteral, syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return true
	case syntax.OpConcat, syntax.OpCapture:
		for _, sub := range re.Sub {
			if !uniquePrefix(sub) {
				return false
			}
		}
		return true
	case syntax.OpAlternate:
		seen := map[rune]bool{}
		for _, sub := range re.Sub {
			if sub.Op != syntax.OpLiteral || sub.Flags&syntax.FoldCase != 0 || len(sub.Rune) == 0 || seen[sub.Rune[0]] {
				return false
			}
			seen[sub.Rune[0]] = true
		}
		return true
	}
	return false
}

func conditionArgs(args []string) []string {
	if len(args) == 0 || !strings.HasPrefix(args[0], "(") || !strings.HasSuffix(args[len(args)-1], ")") {
		return nil
	}
	args = slices.Clone(args)
	args[0] = strings.TrimPrefix(args[0], "(")
	args[len(args)-1] = strings.TrimSuffix(args[len(args)-1], ")")
	if args[0] == "" {
		args = args[1:]
	}
	if len(args) > 0 && args[len(args)-1] == "" && len(args) != 3 {
		args = args[:len(args)-1]
	}
	return args
}

func ifConditions(args []string) []model.RouteCondition {
	args = conditionArgs(args)
	if len(args) == 1 && setName.MatchString(args[0]) {
		return []model.RouteCondition{{Source: args[0], Op: "nregex", Value: "^0?$"}}
	}
	if len(args) != 3 || !setName.MatchString(args[0]) {
		return nil
	}
	op := map[string]string{"=": "eq", "!=": "ne", "~": "regex", "~*": "iregex", "!~": "nregex", "!~*": "niregex"}[args[1]]
	c := model.RouteCondition{Source: args[0], Op: op, Value: args[2]}
	switch op {
	case "":
		return nil
	case "eq", "ne":
		if strings.Contains(c.Value, "$") {
			return nil
		}
	default:
		if len(c.Value) > 2048 || c.Value == "" {
			return nil
		}
		if _, err := regexp.Compile(c.Value); err != nil {
			prefix, tail, found := strings.Cut(c.Value, "(?!")
			excluded, closed := strings.CutSuffix(tail, ")")
			if op != "regex" || !found || !closed || !strings.HasPrefix(prefix, "^") {
				return nil
			}
			re, err := syntax.Parse(prefix, syntax.Perl)
			if err != nil || re.Op != syntax.OpConcat || re.Sub[0].Op != syntax.OpBeginText || !uniquePrefix(re) {
				return nil
			}
			// Parse the assertion independently. Otherwise "(?!foo)(bar)"
			// would accidentally become a negative match on "foobar".
			if _, err := syntax.Parse(excluded, syntax.Perl); err != nil {
				return nil
			}
			negative := prefix + "(?:" + excluded + ")"
			if _, err := regexp.Compile(negative); err != nil || len(negative) > 2048 {
				return nil
			}
			c.Value = prefix
			return []model.RouteCondition{{Source: c.Source, Op: "nregex", Value: negative}, c}
		}
	}
	return []model.RouteCondition{c}
}

func (v *content) conditional(d directive) (string, string) {
	when := ifConditions(d.args)
	if len(when) == 0 || len(d.body) == 0 {
		return "unsupported", "if 需要变量条件和可转换的 RE2 表达式"
	}
	rule := model.Rewrite{When: when}
	for i, child := range d.body {
		if set, ok := assignment(child); ok {
			rule.Set = append(rule.Set, set)
			continue
		}
		if i == len(d.body)-1 && child.body == nil {
			switch child.name {
			case "rewrite":
				status, detail := v.rewrite(child, when)
				if status != "unsupported" {
					v.web.Rewrites[len(v.web.Rewrites)-1].Set = rule.Set
				}
				return status, detail
			case "return":
				code, _ := strconv.Atoi(child.arg(0))
				if (code == 403 || code == 404) && len(child.args) == 1 {
					rule.NginxReturn, rule.Code = true, code
					continue
				}
				if model.ValidRedirect(code) && len(child.args) == 2 {
					rule.NginxReturn, rule.DropQuery = true, true
					rule.Code, rule.Replacement = code, child.arg(1)
					continue
				}
			}
		}
		return "unsupported", "if 仅支持依次赋值，末尾可重写、重定向或返回无正文的 403、404"
	}
	v.web.Rewrites = append(v.web.Rewrites, rule)
	return "converted", ""
}
