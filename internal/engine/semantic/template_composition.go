package semantic

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// safeDisplayComposition is additional evidence for a complete paragraph
// in a verified document field. A heading or an isolated formatted slot
// does not establish this. Require prose with a complete sentence or
// distinct references in a labelled composition, and a fixed formatter.
// This cannot establish what an application binds to its data or helpers.
func safeDisplayComposition(value string) bool {
	return parseDisplayParagraph(value, compositionForm)
}

// Keep the strict action grammar authoritative. Validate the entire
// selector before projecting a two-key path onto its last slot for the
// ordinary prefix, pipeline, arity and canonical width checks.
func (p *displayParagraph) action(body string) (slot string, formatted bool) {
	// The detector recognizes the trim markers with a literal space.
	if strings.HasPrefix(body, "-\t") || strings.HasSuffix(body, "\t-") {
		return "", false
	}
	body = strings.ReplaceAll(body, "\t", " ")
	if strings.Contains(body, "\"") {
		p.mapOnly = true
		return numericDisplay(body)
	}
	head, _, _ := strings.Cut(strings.TrimSuffix(body, " -"), "|")
	head = strings.TrimRight(head, " ")
	start := strings.IndexByte(head, '.')
	if start < 0 {
		return "", false
	}
	slot = head[start:]
	root, leaf, nested := strings.Cut(slot[1:], ".")
	if nested {
		// A Go template can invoke an exported niladic method at
		// either step of a path. Admit only lower-initial map keys.
		p.mapOnly = true
		if root == "" || leaf == "" || strings.Contains(leaf, ".") || !displayOperand(slot) ||
			root[0] < 'a' || leaf[0] < 'a' || !compositionKey(leaf) {
			return "", false
		}
		body = head[:start] + "." + leaf + body[len(head):]
	}
	formatted, ok := parseDisplayAction(body, p.formatter)
	if !ok || !compositionKey(root) {
		return "", false
	}
	return slot, formatted
}

// Fixed case conversions and whitespace formatting are unary. The two
// width-taking variants must meet the same canonical decimal bounds as
// indent and truncate. No user-provided format, delimiter or second slot.
func (p *displayParagraph) formatter(part string) bool {
	name, args, _ := strings.Cut(part, " ")
	switch name {
	case "toUpper", "toLower", "trimSpace", "snakecase", "camelcase", "kebabcase":
		p.mapOnly = true
		return args == ""
	case "nindent", "trunc":
		p.mapOnly = true
		return documentDisplayHelper("indent " + args)
	default:
		return documentDisplayHelper(part)
	}
}

// Numeric presentation only: one fixed decimal directive, one data
// reference, no flags, indexes, extra operands or dynamic width. General
// printf can inspect arbitrary values and does not establish a document.
func numericDisplay(body string) (string, bool) {
	body = strings.Trim(strings.TrimSuffix(strings.TrimPrefix(body, "- "), " -"), " ")
	// A pipe into a command name is independent shell evidence.
	i := strings.LastIndexByte(body, ' ')
	if i < 0 || strings.Contains(body, "|") {
		return "", false
	}
	slot, format := body[i+1:], strings.TrimRight(body[:i], " ")
	spec, ok := strings.CutPrefix(format, "printf ")
	if !ok || len(slot) < 2 || slot[0] != '.' || !displayOperand(slot) || strings.Count(slot, ".") > 2 {
		return "", false
	}
	spec = strings.TrimLeft(spec, " ")
	if spec != "\"%d\"" && spec != "\"%f\"" &&
		!(len(spec) == 6 && spec[:3] == "\"%." && spec[3] >= '0' && spec[3] <= '6' && spec[4:] == "f\"") {
		return "", false
	}
	for key := range strings.SplitSeq(slot[1:], ".") {
		if key[0] < 'a' || !compositionKey(key) {
			return "", false
		}
	}
	return slot, true
}

var reflectionWord = regexp.MustCompile(`(?i)^(?:get|type|reflect(?:ion)?|inspect|module|attrs?|attributes?|getattr|setattr|mro|bases|subclasses|metaclass)$`)

// The slot parser has already checked ASCII names. Also check each word
// in compound keys so that a suffix or a prefix cannot mask a restricted
// selector or a sensitive name.
func compositionKey(key string) bool {
	for part := range strings.FieldsFuncSeq(key, func(r rune) bool { return r == '_' || r >= '0' && r <= '9' }) {
		start := 0
		for i := 1; i <= len(part); i++ {
			// Break at the start of a capitalized word, keeping an
			// acronym together even when another word follows it.
			if i < len(part) && (part[i] >= 'a' || part[i-1] < 'a' && (i+1 == len(part) || part[i+1] < 'a')) {
				continue
			}
			word := part[start:i]
			if restrictedSelector.MatchString(word) || sensitiveText(word) || reflectionWord.MatchString(word) {
				return false
			}
			start = i
		}
	}
	return true
}

type displayParagraph struct {
	closer rune
	words  int
	// A path, numeric format or extended presentation feature requires
	// lower-initial keys throughout, including earlier and later actions.
	mapOnly bool
	accents bool
	// Track literal evidence for interpolation without relaxing the
	// ordinary composition grammar or scanning the text a second time.
	substantial, looseQuote bool
}

// Only selected diacritics and vowel signs attached to a letter in
// literal prose. Recheck the spelling without marks for sensitive and
// legacy names. Format controls and variation selectors remain excluded.
func stripDisplayAccent(r rune) rune {
	if r >= '\u0300' && r <= '\u030c' || r == '\u0327' || r == '\u0328' ||
		r >= '\u064b' && r <= '\u0652' || r >= '\u093e' && r <= '\u094d' {
		return -1
	}
	return r
}

// A single balanced layer of typographical quotation may span slots.
// All remaining stretches must satisfy the ordinary plain-text grammar.
func (p *displayParagraph) literal(text string) bool {
	start, letters, run := 0, 0, 0
	for i, r := range text {
		if r >= 0xff01 && r <= 0xff5e && (unicode.IsLetter(r) || unicode.IsDigit(r)) {
			return false
		}
		if unicode.IsLetter(r) {
			// Unlike the word count, this run spans only consecutive
			// letters. A combining mark interrupts it.
			run++
			p.substantial = p.substantial || run == 4
			letters++
			if letters == 2 {
				p.words++
			}
			continue
		}
		if r == '\'' || r == '’' {
			// Only an apostrophe inside a word can be used in both forms.
			next, _ := utf8.DecodeRuneInString(text[i+utf8.RuneLen(r):])
			p.looseQuote = p.looseQuote || run == 0 || !unicode.IsLetter(next)
		}
		run = 0
		previous := letters
		letters = 0
		switch r {
		case '“', '《', '「', '『', '«', '‹':
			if p.closer != 0 {
				return false
			}
			p.closer = r + 1
			if r == '«' {
				p.closer = '»'
			}
			p.mapOnly = p.mapOnly || r == '«' || r == '‹'
		case '”', '》', '」', '』', '»', '›':
			if p.closer != r {
				return false
			}
			p.closer = 0
		case '•', '·', '…', '\u3000':
		case '،', '؟', '।', '¡', '¿', '・', '\u00a0', '\u202f':
			p.mapOnly = true
		default:
			if stripDisplayAccent(r) != -1 {
				continue
			}
			if previous == 0 || i == start {
				return false
			}
			letters = previous
			p.mapOnly, p.accents = true, true
		}
		if !templatePlainText(text[start:i]) {
			return false
		}
		start = i + utf8.RuneLen(r)
	}
	return templatePlainText(text[start:])
}
