package semantic

import (
	"bytes"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/corazawaf/libinjection-go"

	"mogate/internal/model"
)

// VerifyCorazaProgram is a second opinion on one 942230 match. Even a
// syntactically valid program cannot explain a semantic detector finding.
func (a *Adapter) VerifyCorazaProgram(site model.Site, r *http.Request, args map[string]string, key, captureText string) bool {
	c := site.CRSOverride
	if c.Enabled && (c.ParanoiaLevel != 1 || c.AnomalyThreshold != 5 || len(c.DisabledGroups) > 0) {
		return false
	}
	if !a.documentChecksEnabled(site) || site.MergedPlain || len(site.SemanticEditors) != 0 ||
		len(args) == 0 || len(args) > 128 || !documentEnvelopeWithEscape(r, `\u0026`) || !route.MatchString(r.URL.Path) {
		return false
	}
	media, _, err := bodyMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return false
	}
	body, err := capture(r)
	if err != nil || int64(len(body)) != r.ContentLength || !utf8.Valid(body) {
		return false
	}
	source := args[key]
	if !programSource(source, captureText) {
		return false
	}
	bound := false
	review := jsonNameReview{checkString: func(path, value string) bool {
		if path != key {
			return value != source && programCompanion(value)
		}
		if bound {
			return false
		}
		bound = value == source
		return bound
	}}
	if !review.document(bytes.NewReader(body), args, 0) || !bound {
		return false
	}
	s := scan{cfg: model.DefaultSemanticConfig()}
	s.cfg.Threshold = 1
	s.protocol(r)
	if strings.Contains(source, "+") {
		s.inspect(strings.ReplaceAll(source, "+", " "))
	}
	status := s.inspectFields(r, false, true, nil)
	return status.complete && !status.tooManyArgs && s.signals == 0
}

var programKeyPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$`)

func programKey(key string) bool {
	return programKeyPattern.MatchString(key) && !sensitiveText(key) && !strings.Contains(key, "--")
}

var (
	programWord = regexp.MustCompile(`[a-zA-Z_][a-zA-Z_0-9]*`)
	programText = regexp.MustCompile(`^[\pL\pN_ \t\r\n.,:;，。；、：/+-]*$`)
	programMath = regexp.MustCompile(`\b[A-Za-z]\([a-zA-Z0-9_ +*/-]{1,32}\)`)
	memberChain = regexp.MustCompile(`[\pL_][\pL\pN_]*([ \t]*->[ \t]*[\pL_][\pL\pN_]*)+`)
)

// Siblings can be short notes, numeric work or simple expressions, never
// arbitrary free-form documents, encoded data or a second conditional.
func programCompanion(v string) bool {
	if len(v) > 256 || sensitiveText(v) || foldWide(v) != v ||
		strings.Contains(v, "--") || strings.Contains(v, "/*") || strings.Contains(v, "..") ||
		strings.Contains(v, "*/") || strings.Contains(v, "//") {
		return false
	}
	if hit, _ := libinjection.IsSQLi(v); hit {
		return false
	}
	if _, encoded := tryDecodeBase64(v); encoded {
		return false
	}
	names := programWord.FindAllString(v, -1)
	for _, name := range names {
		if programSQLWord(name) {
			return false
		}
	}
	// Keep short assignments separate from prose. Every statement must
	// have an identifier on the left and a terminating semicolon.
	if strings.ContainsAny(v, "=[]") || strings.Contains(v, "++") {
		p := programParser{text: v, tokens: programToken.FindAllStringIndex(v, -1), names: names}
		for len(p.tokens) > 0 {
			if !p.assignment() || !p.take(";") {
				return false
			}
		}
		return true
	}
	// Reduce only complete mathematical notation and linked identifiers.
	// Residual brackets, comparisons or other syntax are not plain notes.
	v = programMath.ReplaceAllString(v, "x")
	v = memberChain.ReplaceAllString(v, "x")
	v = strings.TrimSpace(v)
	return v == "" || programText.MatchString(v) && !strings.ContainsAny(v[len(v)-1:], "+-/")
}

// Database type names, system procedure namespaces and external data
// sources are ambiguous even when the word alone is below the SQL threshold.
var databaseName = regexp.MustCompile(`(?i)^(?:(?:xp|sp|utl|dbms|pg|sys|sqlite|sql|ora|dba|v)_|(?:n?(?:var)?char2?|varbinary|longtext|tinytext|mediumtext|clob|blob|rowid|rowversion|sysname|sysdate|systimestamp|openquery|openrowset|opendatasource|dblink|external|bulk|outfile|dumpfile)$)`)

func programSQLWord(name string) bool {
	w := strings.ToUpper(name)
	return !sqlEditorToken(token{k: word, text: w}) || sqlCallCandidate(w) || databaseName.MatchString(w)
}
