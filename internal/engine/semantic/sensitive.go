package semantic

import (
	"regexp"
	"regexp/syntax"
	"strings"
	"unicode/utf8"
)

var sensitiveField = regexp.MustCompile(`(?i)authorization|cookie|token|password|passwd|passphrase|secret|api[-_]?key|session|credential|csrf|signature|referer|\b(auth|pwd|key)\b`)
var sensitiveFragments = requiredFragments(sensitiveField.String())

// Compile one required literal per branch directly from the redaction
// expression. If any branch lacks a proof, use the regexp unconditionally.
// Keeping whole fragments avoids a full regexp scan on ordinary words
// that happen to start with the same pair of letters as a sensitive key.
type fragmentIndex [utf8.RuneSelf][]string

func requiredFragments(pattern string) *fragmentIndex {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	var index fragmentIndex
	var add func(*syntax.Regexp) bool
	add = func(r *syntax.Regexp) bool {
		switch r.Op {
		case syntax.OpLiteral:
			if len(r.Rune) < 2 {
				return false
			}
			for _, c := range r.Rune {
				if c >= utf8.RuneSelf {
					return false
				}
			}
			key := r.Rune[0] | 0x20
			index[key] = append(index[key], string(r.Rune))
			return true
		case syntax.OpAlternate:
			for _, branch := range r.Sub {
				if !add(branch) {
					return false
				}
			}
			return true
		case syntax.OpConcat, syntax.OpCapture:
			for _, part := range r.Sub {
				if add(part) {
					return true
				}
			}
		}
		return false
	}
	if !add(re) {
		return nil
	}
	return &index
}

func sensitiveText(text string) bool {
	if sensitiveFragments != nil {
		for i := 0; i < len(text); i++ {
			if text[i] >= utf8.RuneSelf {
				return sensitiveField.MatchString(text)
			}
			for _, part := range sensitiveFragments[text[i]|0x20] {
				if len(text)-i >= len(part) && strings.EqualFold(text[i:i+len(part)], part) {
					return sensitiveField.MatchString(text)
				}
			}
		}
		return false
	}
	return sensitiveField.MatchString(text)
}
