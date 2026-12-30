package semantic

import (
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/corazawaf/libinjection-go"
	"golang.org/x/text/unicode/norm"

	"mogate/internal/model"
)

// VerifyCorazaText is only for an isolated lossy 942100 match. Reparse one
// carrier independently, without changing the bytes forwarded to the origin.
func (a *Adapter) VerifyCorazaText(site model.Site, r *http.Request, key, value string) bool {
	if !a.documentChecksEnabled(site) || r == nil || r.URL == nil || !documentHeaders(r) ||
		!documentName(key) || !unicodeWords(value) || !route.MatchString(r.URL.Path) ||
		isSensitivePath(r.URL.Path) || r.URL.RawPath != "" || r.URL.Opaque != "" ||
		r.RequestURI != "" && r.RequestURI != r.URL.RequestURI() ||
		len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || len(r.Header.Values("Trailer")) != 0 ||
		len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Transfer-Encoding")) != 0 {
		return false
	}
	raw, location := r.URL.RawQuery, "query"
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if r.ContentLength != 0 || r.Body != nil && r.Body != http.NoBody ||
			len(r.Header.Values("Content-Length")) != 0 || len(r.Header.Values("Content-Type")) != 0 {
			return false
		}
	case http.MethodPost:
		media, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
		if !documentEnvelope(r, false) || !strings.EqualFold(strings.TrimSpace(media), "application/x-www-form-urlencoded") {
			return false
		}
		data, err := capture(r)
		if err != nil || int64(len(data)) != r.ContentLength {
			return false
		}
		raw, location = string(data), "form"
	default:
		return false
	}
	if len(raw) > documentBytes || strings.Count(raw, "&") >= documentFields {
		return false
	}
	args, err := url.ParseQuery(raw)
	if err != nil || len(args) != strings.Count(raw, "&")+1 || args.Get(key) != value {
		return false
	}
	seen := make(map[string]bool, len(args))
	for name, values := range args {
		folded := strings.ToLower(name)
		if !documentName(name) || seen[folded] || len(values) != 1 {
			return false
		}
		seen[folded] = true
		if name != key && (!asciiWord(values[0]) || !documentMetadata(values[0]) || sqlKeyword(strings.ToUpper(values[0]))) {
			return false
		}
	}
	return a.verifyCorazaFP(r, []int{942100}, field{Location: location, Name: key, Value: value})
}

// Accept letters, attached vowel signs/diacritics, decimal digits and plain
// spaces. Check compatibility decompositions too: marks must not hide SQL
// words, and a compatibility character must not expand to syntax.
func unicodeWords(value string) bool {
	if len(value) > 2048 || !utf8.ValidString(value) || foldWide(value) != value {
		return false
	}
	for _, text := range []string{value, norm.NFKD.String(value)} {
		var plain strings.Builder
		var base, nonASCIIText bool
		for _, r := range text {
			switch {
			case unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector):
				return false
			case unicode.In(r, unicode.Lu, unicode.Ll, unicode.Lt, unicode.Lo):
				base = true
				nonASCIIText = nonASCIIText || r > unicode.MaxASCII
				plain.WriteRune(r)
			case r == ' ' || unicode.IsDigit(r):
				// Digits separate words and cannot anchor a combining mark.
				base = false
				plain.WriteByte(' ')
			case base && unicode.In(r, unicode.Mn, unicode.Mc):
				nonASCIIText = true
			default:
				return false
			}
		}
		if !nonASCIIText {
			return false
		}
		for word := range strings.FieldsFuncSeq(strings.ToUpper(plain.String()), func(r rune) bool { return r < 'A' || r > 'Z' }) {
			if sqlKeyword(word) || sqlMetadata(word) || sqlDangerousCall(word) {
				return false
			}
		}
	}
	// The caller has checked the raw bytes with the same operator.
	if canonical := norm.NFKC.String(value); canonical != value {
		if hit, _ := libinjection.IsSQLi(canonical); hit {
			return false
		}
	}
	return true
}
