package semantic

import (
	"net/http"
	"strings"
	"unicode/utf8"

	"mogate/internal/model"
)

// VerifyCorazaDisplay is only for an independently attributed pair of
// transaction matches. Neither explicit editor bindings nor a successful
// SQL document proof can authorize this review.
func (a *Adapter) VerifyCorazaDisplay(site model.Site, r *http.Request, key, value string, xmlNode bool) bool {
	return key != "" && len(site.SemanticEditors) == 0 && a.documentChecksEnabled(site) &&
		reviewDocument(r, "sem-ssti", value, documentTarget{key: key, xml: xmlNode}, nil, nil)
}

func displayEvidence(value string, transaction bool) bool {
	if transaction {
		return numericParagraph(value)
	}
	return safeTemplateDocument(value) || composedDisplay(value) || optionalDisplay(value)
}

// A shell-related finding needs an independent explanation of the whole
// field. Exactly one fixed decimal display, within a complete paragraph.
// Other actions may only display ordinary lower-initial data keys. No
// pipes, arbitrary format strings, user-supplied width or helper calls.
func numericParagraph(value string) bool {
	if len(value) > 4096 || !strings.Contains(value, "printf") || strings.ContainsAny(value, "|*") ||
		strings.Count(value, "\"") != 2 {
		return false
	}
	last, _ := utf8.DecodeLastRuneInString(strings.TrimRight(value, paragraphSpace))
	return strings.ContainsRune(".!?。！？؟।", last) &&
		parseDisplayParagraph(value, compositionForm|interpolationForm|requireNumber)
}

func displayKeys(slot string) bool {
	if len(slot) < 2 || slot[0] != '.' || strings.Count(slot, ".") > 2 || !displayOperand(slot) {
		return false
	}
	for key := range strings.SplitSeq(slot[1:], ".") {
		if key[0] < 'a' || !compositionKey(key) || interpolationKeyword.MatchString(key) {
			return false
		}
	}
	return true
}
