package semantic

import (
	"bytes"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"

	"mogate/internal/model"
)

var (
	messageTextPath = regexp.MustCompile(`^json\.messages\.[0-9]+\.text$`)
	booleanPair     = regexp.MustCompile(`(?i)\btrue[ \t]+or[ \t]+false\b`)
	questionLead    = regexp.MustCompile(`(?:^|[\n:：。！？（(“]|\pL{2,}[ \t]+)$`)
	questionEnd     = regexp.MustCompile(`^[ \t]*[.?:：。？）)]`)
	questionWords   = regexp.MustCompile(`\pL{2,}`)
)

// A boolean label must belong to a sentence, not a standalone predicate.
// Require a unique original message, then check every view again. The SQL
// parser can explain only the literal pair, never a larger expression.
func reviewBooleanQuestion(r *http.Request, source string, standalone bool) bool {
	if len(source) > 8192 || suspicious(source) || strings.Contains(source, "/*") ||
		!documentEnvelopeWithEscape(r, `\\`) || !route.MatchString(r.URL.Path) {
		return false
	}
	// An explanation can quote its own prompt. Check each occurrence,
	// including those beyond the attack log's truncated payload preview.
	matches := booleanPair.FindAllStringIndex(source, 9)
	if len(matches) == 0 || len(matches) > 8 {
		return false
	}
	for _, m := range matches {
		left, right := source[:m[0]], source[m[1]:]
		if !questionLead.MatchString(left) || !questionEnd.MatchString(right) ||
			!questionWords.MatchString(left) && !questionWords.MatchString(right) {
			return false
		}
	}
	media, _, err := bodyMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return false
	}
	body, err := capture(r)
	if err != nil || int64(len(body)) != r.ContentLength {
		return false
	}
	// The flattened path alone cannot distinguish an array from an
	// object with numeric keys.
	var envelope struct{ Messages []struct{ Text string } }
	if json.Unmarshal(body, &envelope) != nil || len(envelope.Messages) == 0 {
		return false
	}
	bound := false
	review := jsonNameReview{checkString: func(path, value string) bool {
		if value != source {
			return true
		}
		if bound || !messageTextPath.MatchString(path) {
			return false
		}
		bound = true
		return true
	}}
	if !review.document(bytes.NewReader(body), nil, 0) || !bound {
		return false
	}
	s := scan{cfg: model.DefaultSemanticConfig(), questionText: source, questionFolded: foldWide(source)}
	s.cfg.Threshold = 1
	s.protocol(r)
	status := s.inspectFields(r, standalone, true, nil)
	return status.complete && !status.tooManyArgs && s.signals == 0
}

func (s *scan) questionPair(n sqlNode, value string) bool {
	if s.location != "json" || s.name != "text" || (value != s.questionText && value != s.questionFolded) {
		return false
	}
	b, ok := n.(*sqlBinaryExpr)
	if !ok || b.op != "OR" {
		return false
	}
	// English "the statement is true or false" also parses as an IS
	// comparison. Accept only a single ordinary noun before IS.
	left := b.left
	if cmp, ok := left.(*sqlBinaryExpr); ok && cmp.op == "IS" {
		if _, ok := cmp.left.(*sqlIdent); !ok {
			return false
		}
		left = cmp.right
	}
	l, lok := left.(*sqlLiteral)
	r, rok := b.right.(*sqlLiteral)
	return lok && rok && l.text == "TRUE" && r.text == "FALSE"
}
