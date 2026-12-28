package proxy

import (
	"fmt"
	"maps"
	"regexp"
	"strings"

	"mogate/internal/model"
)

// Compile in declaration order. Each scope gets a separate symbol table;
// named captures exist only during the successful branch of their condition.
func (p *compiledPolicy) compileRewrites(names, reserved map[string]bool) error {
	if len(p.Rewrites) > 64 {
		return fmt.Errorf("最多允许 64 条重写")
	}
	assignments := 0
	for _, rule := range p.Rewrites {
		conditions, err := compileConditions(rule.When, names)
		if err != nil {
			return err
		}
		step := rewriteRule{Rewrite: rule, conditions: conditions}
		if rule.NginxReturn && (rule.Code == 403 || rule.Code == 404) {
			if len(rule.When) == 0 || rule.Pattern != "" || rule.Replacement != "" || rule.Rematch || rule.IgnoreCase || rule.DropQuery {
				return fmt.Errorf("返回 403 或 404 需要匹配条件，不能同时设置重写或跳转")
			}
		} else if rule.Code != 0 && !model.ValidRedirect(rule.Code) {
			return fmt.Errorf("重写状态码无效")
		}
		if len(rule.Set) > 0 || rule.NginxReturn {
			assignments += len(rule.Set)
			if assignments > 64 {
				return fmt.Errorf("每个重写作用域最多允许 64 次赋值")
			}
			var capture *regexp.Regexp
			for _, c := range conditions {
				if c.Op == "regex" || c.Op == "iregex" {
					capture = c.pattern
				}
			}
			local, groups := maps.Clone(names), 0
			if capture != nil {
				groups = capture.NumSubexp()
				for _, name := range capture.SubexpNames() {
					if name == "" {
						continue
					}
					if !mapNamePattern.MatchString(name) || builtinVariable(name) || local[name] {
						return fmt.Errorf("捕获变量 %q 无效或重复", name)
					}
					local[name] = true
				}
			}
			for _, set := range rule.Set {
				if !mapNamePattern.MatchString(set.Name) || builtinVariable(set.Name) || reserved[set.Name] || local[set.Name] && !names[set.Name] {
					return fmt.Errorf("赋值变量 %q 无效或与已有变量冲突", set.Name)
				}
				if err := checkTemplate(set.Value, local, groups); err != nil {
					return err
				}
				local[set.Name], names[set.Name] = true, true
			}
			if rule.NginxReturn && rule.Code < 400 {
				if rule.Code == 0 || rule.Pattern != "" || rule.Rematch || rule.IgnoreCase || !rule.DropQuery {
					return fmt.Errorf("return 需要有效跳转码和独立的地址模板")
				}
				step.returnOrigin, err = checkReturn(rule.Replacement, local, groups)
				if err != nil {
					return err
				}
			} else if !rule.NginxReturn && rule.Pattern == "" && (rule.Replacement != "" || rule.Code != 0 || rule.Rematch || rule.IgnoreCase || rule.DropQuery) {
				return fmt.Errorf("单独赋值不能设置重写参数")
			}
		}
		if rule.Pattern != "" || len(rule.Set) == 0 && !rule.NginxReturn {
			step.re, err = expression(rule.Pattern, rule.IgnoreCase)
			if err != nil {
				return err
			}
			if err := checkLocation(rule.Replacement, names, step.re.NumSubexp(), rule.Code != 0); err != nil {
				return err
			}
		}
		p.rewrites = append(p.rewrites, step)
	}
	return nil
}

// A serialized URI variable may follow a fixed origin directly. Pin that
// origin and check the boundary again after expansion, before any redirect.
func checkReturn(dest string, names map[string]bool, groups int) (string, error) {
	if err := checkTemplate(dest, names, groups); err != nil {
		return "", err
	}
	if prefix, _, found := strings.Cut(dest, "$"); found {
		if u, ok := absoluteHTTP(prefix); ok && u.Path == "" && !strings.ContainsAny(prefix, "?#") {
			return prefix, nil
		}
	}
	return "", checkLocation(dest, names, groups, true)
}

func (s *requestState) runAssignments(rule rewriteRule) (bool, error) {
	// Isolate captures from location matching. Only explicit assignments
	// persist in the request-local variable map.
	v := s.vars
	defer func() { s.vars.id, s.vars.rawQuery = v.id, v.rawQuery }()
	v.nginxIf, v.captures = true, nil
	ok, err := matchesAll(rule.conditions, &v)
	if !ok || err != nil {
		return false, err
	}
	if len(rule.Set) > 0 && v.custom == nil {
		v.custom = make(map[string]string)
		s.vars.custom = v.custom
	}
	for _, set := range rule.Set {
		value, err := v.expand(set.Value)
		if err != nil {
			return false, err
		}
		v.custom[set.Name] = value
	}
	if rule.NginxReturn {
		if rule.Code >= 400 {
			s.code, s.earlyStatus = rule.Code, true
			return true, nil
		}
		dest, err := v.expand(rule.Replacement)
		if err != nil {
			return false, err
		}
		if rule.returnOrigin != "" {
			tail, ok := strings.CutPrefix(dest, rule.returnOrigin)
			if !ok || tail != "" && !strings.ContainsAny(tail[:1], "/?#") {
				return false, fmt.Errorf("跳转变量不得改变目标主机或端口")
			}
		}
		return true, s.setRedirect(dest, rule.Code)
	}
	return true, nil
}
