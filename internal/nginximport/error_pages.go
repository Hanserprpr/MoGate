package nginximport

import (
	"fmt"
	"strconv"
	"strings"

	"mogate/internal/model"
)

// Nginx inherits each set of error_page directives as a unit. Native MoGate
// pages normally cascade per status, so record the distinction on import.
func (v *content) importErrors(c *ImportCandidate, parent content, scope contentScope, label string) {
	if len(v.errorDirectives) == 0 {
		return
	}
	v.web.ErrorPages = nil
	v.web.ReplaceErrorPages = scope == locationScope
	if v.web.InterceptErrors == "" && parent.web.InterceptErrors == "" {
		v.web.InterceptErrors = "off"
	}
	for i, d := range v.errorDirectives {
		if scope == serverScope && c.Site.TLSEnabled && d.body == nil && len(d.args) == 2 && d.arg(0) == "497" && d.arg(1) == sameHostHTTPS {
			v.web.Redirect497 = true
			c.Report[v.errorRows[i]] = report(d, label, "converted", "TLS 端口的明文请求仅对本站明确绑定的域名返回 302")
			continue
		}
		pages, err := errorPages(d, v.root)
		if err == nil && len(v.web.ErrorPages)+len(pages) > 32 {
			err = fmt.Errorf("最多允许 32 个错误页")
		}
		if err != nil {
			c.reject(err.Error())
			c.Report[v.errorRows[i]] = report(d, label, "unsupported", err.Error())
			continue
		}
		v.web.ErrorPages = append(v.web.ErrorPages, pages...)
	}
}

func errorPages(d directive, root string) ([]model.ErrorPage, error) {
	target, codes := d.args[len(d.args)-1], d.args[:len(d.args)-1]
	var page model.ErrorPage
	keepStatus := false
	if strings.HasPrefix(target, "@") {
		if len(target) > 64 {
			return nil, fmt.Errorf("error_page 命名路径最长 64 字节")
		}
		page.Named = target
		last := codes[len(codes)-1]
		if value, ok := strings.CutPrefix(last, "="); ok {
			codes = codes[:len(codes)-1]
			if value != "" {
				n, err := strconv.Atoi(value)
				if err != nil || n < 400 || n > 599 {
					return nil, fmt.Errorf("error_page 命名路径仅支持 4xx/5xx 响应状态码")
				}
				page.Status = n
			}
		} else {
			keepStatus = true
		}
	} else if root != "" && strings.HasPrefix(target, "/") && (strings.HasSuffix(target, ".htm") || strings.HasSuffix(target, ".html")) {
		page.File, page.Root = target, root
	} else {
		return nil, fmt.Errorf("error_page 需要固定响应的命名路径，或静态 root 和本地 HTML 文件")
	}
	if len(codes) == 0 {
		return nil, fmt.Errorf("error_page 缺少源状态码")
	}
	if len(codes) > 32 {
		return nil, fmt.Errorf("最多允许 32 个错误页")
	}
	var out []model.ErrorPage
	for _, value := range codes {
		code, err := strconv.Atoi(value)
		if err != nil || code < 400 || code > 599 {
			return nil, fmt.Errorf("error_page 只支持固定的 4xx/5xx 状态码")
		}
		page.Code = code
		if keepStatus {
			page.Status = code
		}
		out = append(out, page)
	}
	return out, nil
}

type responseFormat struct {
	mediaType string
	charset   string
	types     []string
}

func (f responseFormat) contentType() string {
	typ := f.mediaType
	if typ == "" {
		typ = "text/plain"
	}
	if f.charset == "" || f.charset == "off" {
		return typ
	}
	if typ == "text/html" || f.types == nil && typ == "text/plain" {
		return typ + "; charset=" + f.charset
	}
	for _, t := range f.types {
		if strings.EqualFold(t, typ) || t == "*" {
			return typ + "; charset=" + f.charset
		}
	}
	return typ
}
