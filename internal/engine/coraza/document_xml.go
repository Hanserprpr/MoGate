package coraza

import (
	"bytes"
	"encoding/xml"
	"strings"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

type xmlDocumentNode struct {
	path, value string
}

// The connector chooses XML in phase 1. No other kind of XML request
// header or processor activation can supply this proof.
func documentXMLControl(m types.MatchedRule) bool {
	r := m.Rule()
	data := m.MatchedDatas()
	return r.File() == "_inline_" && r.Version() == "" && r.Phase() == types.PhaseRequestHeaders &&
		r.Severity() == types.RuleSeverityUnset && m.Message() == "" && m.Data() == "" &&
		len(data) == 1 && data[0].Variable() == variables.RequestHeaders &&
		data[0].ChainLevel() == 0 && data[0].Key() == "Content-Type" && data[0].Value() == "application/xml"
}

// REQUEST_XML:/* and XML:/* do not identify a node. Require a single
// processor value and reconstruct both its path and its wire encoding.
func documentXMLSource(ct string, body []byte, v plugintypes.TransactionVariables) *xmlDocumentNode {
	return documentXMLNode(ct, body, v, false)
}

func documentXMLNode(ct string, body []byte, v plugintypes.TransactionVariables, display bool) *xmlDocumentNode {
	if ct != "application/xml" || v.RequestBodyProcessor().Get() != "XML" ||
		len(body) == 0 || len(body) > 8192 || !utf8.Valid(body) || len(v.Args().FindAll()) != 0 {
		return nil
	}
	contentType := v.RequestHeaders().FindString("Content-Type")
	if len(contentType) != 1 || contentType[0].Key() != "Content-Type" || contentType[0].Value() != ct {
		return nil
	}
	nodes := v.RequestXML().FindAll()
	if len(nodes) != 1 || nodes[0].Variable() != variables.RequestXML || nodes[0].Key() != "/*" {
		return nil
	}
	value := nodes[0].Value()
	path := documentXMLPath(body, value, display)
	if path == "" {
		return nil
	}
	return &xmlDocumentNode{path: path, value: value}
}

// Reconstruct the only eligible encodings from the unmodified operator
// value. Never unescape arbitrary references, trim, or infer a path from
// Coraza's flattened text. The semantic decoder checks the path and text
// independently using encoding/xml before the decision can be reviewed.
var xmlComparisonText = strings.NewReplacer("<", "&lt;", ">", "&gt;", "'", "&#39;")

func documentXMLPath(body []byte, value string, display bool) string {
	if len(value) == 0 || len(value) > 4096 || strings.TrimSpace(value) != value ||
		strings.ContainsAny(value, "&\r") || strings.Contains(value, "]]>") {
		return ""
	}
	if bytes.IndexByte(body, '&') >= 0 {
		if display {
			// A numeric format includes quotes. Only its canonical XML
			// encoding may use &#34;, never an alias or mixed spelling.
			var text bytes.Buffer
			if !strings.Contains(value, `"`) || strings.ContainsAny(value, "\n\t") ||
				xml.EscapeText(&text, []byte(value)) != nil {
				return ""
			}
			value = text.String()
		} else {
			value = xmlComparisonText.Replace(value)
		}
	} else if strings.Contains(value, "<") {
		return ""
	}
	var names [6]string
	var path strings.Builder
	depth := 0
	for len(body) > 0 && body[0] == '<' {
		name, rest, ok := bytes.Cut(body[1:], []byte(">"))
		if !ok || depth == len(names) || path.Len()+1+len(name) > 128 || !documentPartName.Match(name) {
			return ""
		}
		names[depth] = string(name)
		depth++
		path.WriteByte('/')
		path.Write(name)
		body = rest
	}
	body, ok := bytes.CutPrefix(body, []byte(value))
	if !ok || depth == 0 {
		return ""
	}
	for i := depth - 1; i >= 0; i-- {
		body, ok = bytes.CutPrefix(body, []byte("</"+names[i]+">"))
		if !ok {
			return ""
		}
	}
	if len(body) != 0 {
		return ""
	}
	return path.String()
}
