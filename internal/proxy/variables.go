package proxy

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"mogate/internal/engine/waitingroom"
	"mogate/internal/model"
)

// Variables are expanded once. Values supplied by a client cannot introduce
// new variables, select a destination socket or trigger a recursive lookup.
var tokenPattern = regexp.MustCompile(model.TemplateTokenPattern)
var mapNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,47}$`)

type variables struct {
	request   *http.Request
	effective *url.URL
	query     url.Values
	rawQuery  map[string]string
	ip        string
	id        string
	port      int
	proxyHost string
	custom    map[string]string
	captures  []string
	named     *regexp.Regexp
	nginxIf   bool
}

func variableName(s string) string { return strings.Trim(s[1:], "{}") }

func builtinVariable(k string) bool {
	switch k {
	case "$", "host", "http_host", "uri", "request_uri", "scheme", "args", "query_string", "is_args", "request_method", "remote_addr", "remote_port", "server_port", "request_id", "proxy_host", "proxy_add_x_forwarded_for":
		return true
	}
	return strings.HasPrefix(k, "http_") || strings.HasPrefix(k, "arg_")
}

func checkTemplate(s string, names map[string]bool, groups int) error {
	if len(s) > 8192 || strings.ContainsAny(s, "\r\n\x00") {
		return fmt.Errorf("变量模板过长或包含换行")
	}
	for _, token := range tokenPattern.FindAllString(s, -1) {
		k := variableName(token)
		if builtinVariable(k) || names[k] {
			continue
		}
		if n, err := strconv.Atoi(k); err == nil && n >= 1 && n <= groups {
			continue
		}
		return fmt.Errorf("未定义的变量 %s", token)
	}
	return nil
}

func (v *variables) value(k string) string {
	req := v.request
	u := v.effective
	if u == nil {
		u = req.URL
	}
	switch k {
	case "$":
		return "$"
	case "host":
		return hostName(req.Host)
	case "http_host":
		return req.Host
	case "uri":
		return u.Path
	case "request_uri":
		return req.URL.RequestURI()
	case "scheme":
		if req.TLS != nil {
			return "https"
		}
		return "http"
	case "query_string", "args":
		return u.RawQuery
	case "is_args":
		if u.RawQuery != "" {
			return "?"
		}
		return ""
	case "request_method":
		return req.Method
	case "remote_addr", "proxy_add_x_forwarded_for":
		return v.ip
	case "remote_port":
		_, port, err := net.SplitHostPort(req.RemoteAddr)
		if err != nil {
			return ""
		}
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return ""
		}
		return port
	case "server_port":
		return strconv.Itoa(v.port)
	case "proxy_host":
		return v.proxyHost
	case "request_id":
		if v.id == "" {
			v.id = model.NewID("req")
		}
		return v.id
	}
	if field, ok := strings.CutPrefix(k, "http_"); ok {
		name := strings.ReplaceAll(field, "_", "-")
		if strings.EqualFold(name, "Cookie") {
			h := http.Header{"Cookie": req.Header.Values("Cookie")}
			waitingroom.StripCookies(h)
			stripPassCookie(h)
			return strings.Join(h.Values("Cookie"), "; ")
		}
		return req.Header.Get(name)
	}
	if arg, ok := strings.CutPrefix(k, "arg_"); ok {
		// nginx $arg_name selects the first wire value and never URL-decodes
		// it. Do not change decoded arguments in native route templates.
		if v.nginxIf {
			if v.rawQuery == nil {
				v.rawQuery = make(map[string]string)
				for pair := range strings.SplitSeq(u.RawQuery, "&") {
					if key, value, ok := strings.Cut(pair, "="); ok {
						key = strings.ToLower(key)
						if _, seen := v.rawQuery[key]; !seen {
							v.rawQuery[key] = value
						}
					}
				}
			}
			return v.rawQuery[strings.ToLower(arg)]
		}
		if v.query == nil {
			v.query = u.Query()
		}
		return v.query.Get(arg)
	}
	if n, err := strconv.Atoi(k); err == nil && n > 0 && n < len(v.captures) {
		return v.captures[n]
	}
	if v.named != nil {
		if n := v.named.SubexpIndex(k); n > 0 && n < len(v.captures) {
			return v.captures[n]
		}
	}
	return v.custom[k]
}

const maxExpansion = 16 << 10

func (s *requestState) setEffective(u *url.URL) {
	s.effective = u
	s.vars.effective = u
	s.vars.query = nil
	s.vars.rawQuery = nil
}

func (v *variables) expand(s string) (string, error) {
	return v.render(s, false)
}

// Captures come from the decoded path. Escape them for the part of the
// destination they're inserted into so e.g. %3F never creates new arguments.
func (v *variables) render(s string, location bool) (string, error) {
	if !strings.Contains(s, "$") {
		return s, nil
	}
	var out strings.Builder
	start := 0
	for _, match := range tokenPattern.FindAllStringIndex(s, -1) {
		key := variableName(s[match[0]:match[1]])
		value := v.value(key)
		if location {
			switch key {
			case "request_uri", "args", "query_string", "is_args", "host", "http_host", "scheme":
				// These are already serialized URL components.
			default:
				if strings.Contains(s[:match[0]], "?") {
					value = url.QueryEscape(value)
				} else if strings.HasPrefix(key, "arg_") || strings.HasPrefix(key, "http_") {
					value = url.PathEscape(value)
				} else {
					value = (&url.URL{Path: value}).EscapedPath()
				}
			}
		}
		if out.Len()+match[0]-start+len(value) > maxExpansion {
			return "", fmt.Errorf("变量展开超过上限")
		}
		out.WriteString(s[start:match[0]])
		out.WriteString(value)
		start = match[1]
	}
	out.WriteString(s[start:])
	if out.Len() > maxExpansion {
		return "", fmt.Errorf("变量展开超过上限")
	}
	return out.String(), nil
}

func expression(pattern string, ignoreCase bool) (*regexp.Regexp, error) {
	if len(pattern) > 2048 || pattern == "" {
		return nil, fmt.Errorf("正则表达式为空或过长")
	}
	if ignoreCase {
		pattern = "(?i)" + pattern
	}
	re, err := regexp.Compile(pattern)
	if err == nil && re.NumSubexp() > 64 {
		return nil, fmt.Errorf("正则表达式最多允许 64 个捕获组")
	}
	return re, err
}

type compiledMap struct {
	model.VariableMap
	patterns []*regexp.Regexp
}

func compileMaps(in []model.VariableMap) ([]compiledMap, map[string]bool, error) {
	if len(in) > 32 {
		return nil, nil, fmt.Errorf("最多允许 32 张变量映射表")
	}
	names := map[string]bool{}
	var maps []compiledMap
	for _, m := range in {
		if !mapNamePattern.MatchString(m.Name) || builtinVariable(m.Name) || names[m.Name] || len(m.Cases) > 128 || m.Source == "" {
			return nil, nil, fmt.Errorf("变量映射 %q 名称无效、重复或规则过多", m.Name)
		}
		if err := checkTemplate(m.Source, names, 0); err != nil {
			return nil, nil, err
		}
		if err := checkTemplate(m.Default, names, 0); err != nil {
			return nil, nil, err
		}
		c := compiledMap{VariableMap: m, patterns: make([]*regexp.Regexp, len(m.Cases))}
		for i, entry := range m.Cases {
			groups := 0
			if entry.Regex {
				re, err := expression(entry.Match, entry.IgnoreCase)
				if err != nil {
					return nil, nil, err
				}
				c.patterns[i] = re
				groups = re.NumSubexp()
			}
			if err := checkTemplate(entry.Value, names, groups); err != nil {
				return nil, nil, err
			}
		}
		names[m.Name] = true
		maps = append(maps, c)
	}
	return maps, names, nil
}

func (v *variables) applyMaps(maps []compiledMap) error {
	if len(maps) == 0 {
		return nil
	}
	v.custom = make(map[string]string, len(maps))
	for _, m := range maps {
		source, err := v.expand(m.Source)
		if err != nil {
			return err
		}
		value := m.Default
		for i, entry := range m.Cases {
			if re := m.patterns[i]; re != nil {
				v.captures = re.FindStringSubmatch(source)
				if v.captures == nil {
					continue
				}
			} else if source != entry.Match && !(entry.IgnoreCase && strings.EqualFold(source, entry.Match)) {
				continue
			}
			value = entry.Value
			break
		}
		v.custom[m.Name], err = v.expand(value)
		v.captures = nil
		if err != nil {
			return err
		}
	}
	return nil
}

type condition struct {
	model.RouteCondition
	pattern *regexp.Regexp
}

func compileConditions(input []model.RouteCondition, names map[string]bool) ([]condition, error) {
	if len(input) > 16 {
		return nil, fmt.Errorf("最多允许 16 个匹配条件")
	}
	var result []condition
	for _, c := range input {
		if c.Source == "" {
			return nil, fmt.Errorf("匹配条件缺少来源变量")
		}
		if err := checkTemplate(c.Source, names, 0); err != nil {
			return nil, err
		}
		item := condition{RouteCondition: c}
		switch c.Op {
		case "eq", "ne", "prefix":
		case "regex", "iregex", "nregex", "niregex":
			re, err := expression(c.Value, c.Op == "iregex" || c.Op == "niregex")
			if err != nil {
				return nil, err
			}
			item.pattern = re
		default:
			return nil, fmt.Errorf("不支持的匹配条件 %q", c.Op)
		}
		result = append(result, item)
	}
	return result, nil
}

func matchesAll(conditions []condition, v *variables) (bool, error) {
	for _, c := range conditions {
		actual, err := v.expand(c.Source)
		if err != nil {
			return false, err
		}
		if c.Op == "eq" && actual != c.Value || c.Op == "ne" && actual == c.Value ||
			c.Op == "prefix" && !strings.HasPrefix(actual, c.Value) {
			return false, nil
		}
		if c.pattern != nil {
			negative := c.Op == "nregex" || c.Op == "niregex"
			if v.nginxIf && !negative {
				v.captures = c.pattern.FindStringSubmatch(actual)
				if v.captures == nil {
					return false, nil
				}
				v.named = c.pattern
			} else if c.pattern.MatchString(actual) == negative {
				return false, nil
			}
		}
	}
	return true, nil
}
