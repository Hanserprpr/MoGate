package coraza

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

var (
	documentBoundary = regexp.MustCompile("^[A-Za-z0-9_.-]{1,70}$")
	documentPartName = regexp.MustCompile("^[A-Za-z][A-Za-z0-9_-]{0,63}$")
)

// CRS 4.25.0 rule 922140 initializes the counter for per-part Content-Type
// checks. A plain form has one disposition per part and no other headers.
// Keep the counter at zero and require the exact header count tested by CRS.
func documentMultipartControl(m types.MatchedRule, v plugintypes.TransactionVariables) bool {
	r := m.Rule()
	data := m.MatchedDatas()
	counter := v.TX().Get("multipart_headers_content_counter")
	return r.Version() == documentCRS && r.File() == "@owasp_crs/REQUEST-922-MULTIPART-ATTACK.conf" &&
		r.Phase() == types.PhaseRequestBody && r.Severity() == types.RuleSeverityUnset &&
		m.Message() == "" && m.Data() == "" && len(counter) == 1 && counter[0] == "0" &&
		len(data) == 1 && data[0].Variable() == variables.MultipartPartHeaders &&
		data[0].ChainLevel() == 0 && data[0].Key() == "" &&
		data[0].Value() == strconv.Itoa(len(v.MultipartPartHeaders().FindAll()))
}

// Accept only plain fields as emitted by a standard form writer. Reconcile
// all three Coraza collections with the complete wire bytes, including the
// separators. Any disagreement or extra data leaves the CRS decision intact.
func documentMultipart(ct, boundary string, body []byte, v plugintypes.TransactionVariables) bool {
	if !documentBoundary.MatchString(boundary) || ct != "multipart/form-data; boundary="+boundary ||
		v.MultipartDuplicatePartHeader().Get() != "0" || v.MultipartInvalidQuoting().Get() != "0" ||
		v.MultipartFileLimitExceeded().Get() != "0" || v.MultipartDataAfter().Get() != "0" ||
		len(v.Files().FindAll()) != 0 || len(v.FilesNames().FindAll()) != 0 ||
		len(v.MultipartFilename().FindAll()) != 0 {
		return false
	}
	args := v.ArgsPost().FindAll()
	names := v.MultipartName().FindAll()
	headers := v.MultipartPartHeaders().FindAll()
	if len(args) == 0 || len(args) > 24 || len(args) != len(names) || len(args) != len(headers) {
		return false
	}
	consume := func(s string) bool {
		var ok bool
		body, ok = bytes.CutPrefix(body, []byte(s))
		return ok
	}
	delimiter := "--" + boundary
	if !consume(delimiter) {
		return false
	}
	seen := make(map[string]bool, len(args))
	for i, a := range args {
		name := a.Key()
		folded := strings.ToLower(name)
		if !documentPartName.MatchString(name) || seen[folded] ||
			names[i].Key() != name || names[i].Value() != name || headers[i].Key() != name {
			return false
		}
		seen[folded] = true
		header := "Content-Disposition: form-data; name=\"" + name + "\""
		if headers[i].Value() != header || strings.Contains(a.Value(), delimiter) ||
			!consume("\r\n"+header+"\r\n\r\n") || !consume(a.Value()) || !consume("\r\n"+delimiter) {
			return false
		}
	}
	return bytes.Equal(body, []byte("--")) || bytes.Equal(body, []byte("--\r\n"))
}
