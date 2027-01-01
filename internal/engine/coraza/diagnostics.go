package coraza

import (
	"regexp"
	"slices"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// RuleMsg is also visible in event lists. Do not copy values, captures,
// cookie names or arbitrary application parameter names into it.
func matchDetails(tx types.Transaction, id int, matches []types.MatchData) string {
	var details []string
	for i, d := range matches {
		// Bound work even for repeated matches on the same argument.
		if i == 16 {
			details = append(details, "…")
			break
		}
		var detail string
		switch id {
		case 921140:
			detail = headerDetail(d)
		case 930120:
			detail = matchSource(tx, d)
		case 942230:
			detail = matchSource(tx, d) + conditionalKind(literalCapture(d))
		case 942550:
			detail = matchSource(tx, d) + jsonSQLKind(literalCapture(d))
		}
		if detail == "" || slices.Contains(details, detail) {
			continue
		}
		if len(details) == 4 {
			details = append(details, "…")
			break
		}
		details = append(details, detail)
	}
	if len(details) == 0 {
		return ""
	}
	return " · " + strings.Join(details, "、")
}

var displayHeader = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

func headerDetail(d types.MatchData) string {
	var field string
	switch d.Variable() {
	case variables.RequestHeaders:
		field = "请求头值"
		if displayHeader.MatchString(d.Key()) {
			field = "请求头 " + d.Key() + " 的值"
		}
	case variables.RequestHeadersNames:
		// Here the name itself is the payload.
		field = "请求头名称"
	default:
		return ""
	}
	// MatchData.Value is the operator input after CRS transformations.
	cr, lf := strings.Contains(d.Value(), "\r"), strings.Contains(d.Value(), "\n")
	switch {
	case cr && lf:
		return field + "含回车（CR）和换行（LF）"
	case cr:
		return field + "含回车（CR）"
	case lf:
		return field + "含换行（LF）"
	}
	return ""
}

func matchSource(tx types.Transaction, d types.MatchData) string {
	switch d.Variable() {
	case variables.RequestFilename:
		return "请求路径"
	case variables.RequestCookies:
		return "Cookie 值"
	case variables.RequestCookiesNames:
		return "Cookie 名称"
	case variables.XML, variables.RequestXML:
		return "XML 内容"
	case variables.Args, variables.ArgsNames:
		field := "参数值"
		if d.Variable() == variables.ArgsNames {
			field = "参数名"
		}
		// ARGS combines query and body. Don't guess if both contain the key.
		if view, ok := tx.(interface {
			Variables() plugintypes.TransactionVariables
		}); ok {
			v := view.Variables()
			if len(v.ArgsPath().Get(d.Key())) > 0 {
				return field
			}
			query := len(v.ArgsGet().Get(d.Key())) > 0
			body := len(v.ArgsPost().Get(d.Key())) > 0
			if query && !body {
				return "查询" + field
			}
			if body && !query {
				if v.RequestBodyProcessor().Get() == "JSON" {
					return "JSON " + field
				}
				return "请求体" + field
			}
		}
		return field
	default:
		return "请求内容"
	}
}

// Describe syntax only. A bracketed string need not be valid JSON.
func jsonSQLKind(capture string) string {
	const extract = "json_extract("
	switch {
	case strings.HasPrefix(capture, `"[`) && strings.HasSuffix(capture, `]"`):
		return "（引号内的方括号）"
	case strings.HasPrefix(capture, `"{`) && strings.HasSuffix(capture, `}"`):
		return "（引号内的花括号）"
	case len(capture) >= len(extract) && strings.EqualFold(capture[:len(extract)], extract):
		return "（JSON_EXTRACT 调用）"
	}
	return ""
}

// These labels describe the captured syntax, not the intent of the request.
func conditionalKind(capture string) string {
	part := strings.TrimLeft(capture, " \t\r\n\v\f()")
	prefix := strings.ToLower(part[:min(len(part), 6)])
	switch {
	case strings.HasPrefix(prefix, "if"):
		return "（IF 比较）"
	case strings.HasPrefix(prefix, "case"):
		return "（CASE WHEN）"
	case strings.HasPrefix(prefix, "like"):
		return "（LIKE 比较）"
	case prefix == "select":
		return "（SELECT HAVING）"
	}
	return ""
}
