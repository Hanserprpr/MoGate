package semantic

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

const maxBody = 1 << 20
const maxBase64 = 4096

func inspectionLimit(r *http.Request) int {
	if b, ok := r.Body.(*replay); ok && b.uploadLimit > maxBody && !b.started {
		return b.uploadLimit
	}
	return maxBody
}

type replay struct {
	uploadLimit int
	io.ReadCloser
	data    []byte
	err     error
	started bool
}

// BufferedBody exposes only a complete, untouched snapshot for retry scoring.
func (r *replay) BufferedBody() []byte {
	if r.started || r.err != nil || len(r.data) > maxBody {
		return nil
	}
	return r.data
}

func (r *replay) Read(p []byte) (int, error) {
	r.started = true
	if len(r.data) != 0 {
		n := copy(p, r.data)
		r.data = r.data[n:]
		return n, nil
	}
	if r.err != nil {
		return 0, r.err
	}
	return r.ReadCloser.Read(p)
}

type readFailure struct{ err error }

func (e readFailure) Read([]byte) (int, error) { return 0, e.err }
func capture(r *http.Request) ([]byte, error) {
	src := r.Body
	// A CRS review followed by a semantic scan can inspect the same
	// untouched prefix without copying it or wrapping another reader.
	if prior, ok := src.(*replay); ok && !prior.started {
		return prior.data, prior.err
	}
	data, err := io.ReadAll(io.LimitReader(src, maxBody+1))
	r.Body = &replay{ReadCloser: src, data: data, err: err}
	return data, err
}

type field struct {
	Location, Name, Value             string
	canonical, base64Decoded, private bool
	editor                            editorKind
	xmlEnvelope                       bool
}

var (
	simpleKey       = regexp.MustCompile(`^[a-zA-Z0-9_.\[\]-]*$`)
	route           = regexp.MustCompile(`^[a-zA-Z0-9_./:-]+$`)
	mediaHeader     = regexp.MustCompile(`(?i)^[a-z0-9.+-]+/[a-z0-9.+-]+(\s*;\s*(charset|boundary)="?[a-z0-9._-]+"?)*$`)
	rawUnsafeSyntax = regexp.MustCompile(`(?i)\x00|\.\.|\{\{|\$\{|<%|<!(doctype|entity)|(?:file|php|gopher|dict)://|/etc/passwd|/proc/`)
	unsafeSyntax    = regexp.MustCompile(`(?i)\x00|\.\.|\{\{|\$\{|<%|<!(doctype|entity)|(?:file|php|gopher|dict)://|/etc/passwd|/proc/|%[0-9a-f]{2}`)
)

const invisible = "\u200b\u200c\u200d\u2060\ufeff\u00ad"

func stripZeroWidth(v string) string {
	// All six code points start with one of these UTF-8 bytes.
	if strings.IndexByte(v, 0xe2) < 0 && strings.IndexByte(v, 0xef) < 0 && strings.IndexByte(v, 0xc2) < 0 {
		return v
	}
	var b strings.Builder
	start := 0
	for i, r := range v {
		switch r {
		case '\u200b', '\u200c', '\u200d', '\u2060', '\ufeff', '\u00ad':
			if start == 0 {
				b.Grow(len(v))
			}
			b.WriteString(v[start:i])
			start = i + utf8.RuneLen(r)
		}
	}
	if start == 0 {
		return v
	}
	b.WriteString(v[start:])
	return b.String()
}

func suspiciousRaw(v string) bool {
	return !utf8.ValidString(v) || strings.ContainsAny(v, invisible) || rawUnsafeSyntax.MatchString(v)
}
func suspicious(v string) bool {
	return !utf8.ValidString(v) || strings.ContainsAny(v, invisible) || unsafeSyntax.MatchString(v)
}

func decode(v string) string {
	for range 2 {
		if !strings.Contains(v, "%") {
			break
		}
		next, err := url.PathUnescape(v)
		if err != nil || next == v {
			break
		}
		v = next
	}
	for range 2 {
		if !strings.Contains(v, "&") {
			break
		}
		next := html.UnescapeString(v)
		if next == v {
			break
		}
		v = next
	}
	return v
}

const jsonMaxDepth = 256

func (s *fieldInspector) jsonChild(parent field, name string) field {
	key := decode(name)
	parent.Name = key
	parent.private = parent.private || sensitiveText(key)
	// Alphanumeric keys cannot contain unsafe syntax. Check all other
	// names once, even if a long key owns an array of many values.
	if s.complete && !asciiWord(key) && (!simpleKey.MatchString(key) || suspicious(key)) {
		s.complete = false
	}
	s.inspect(field{Location: "json", Value: key, private: parent.private})
	return parent
}

func (s *fieldInspector) jsonFields(d *json.Decoder, parent field, depth int) bool {
	if depth > jsonMaxDepth {
		return false
	}
	t, err := d.Token()
	if err != nil {
		return false
	}
	binding := s.jsonBinding(parent.canonical)
	switch x := t.(type) {
	case json.Number:
		if binding != nil && binding.document != nil && len(x) > metadataBytes {
			binding.invalid = true
		}
	case string:
		parent.Value = x
		if binding != nil {
			parent.editor = binding.match("json", binding.jsonPath[depth], x)
		}
		s.inspect(parent)
	case json.Delim:
		if binding != nil && binding.document != nil && x == '[' {
			binding.invalid = true
		}
		var seen map[string]bool
		if binding != nil && x == '{' {
			seen = make(map[string]bool)
		}
		for index := 0; d.More(); index++ {
			child := parent
			if x == '{' {
				name, e := d.Token()
				k, ok := name.(string)
				if e != nil || !ok {
					return false
				}
				if binding != nil {
					binding.jsonStep(depth, index, k, seen)
				}
				child = s.jsonChild(parent, k)
			} else if binding != nil {
				binding.jsonStep(depth, index, "", nil)
			}
			if !s.jsonFields(d, child, depth+1) {
				return false
			}
		}
		_, err = d.Token()
	}
	return err == nil
}

// Keep the original byte slices intact around replacements, including invalid
// UTF-8 that may still need interpretation by another decoder.
func foldWide(v string) string {
	if strings.IndexByte(v, 0xef) < 0 && strings.IndexByte(v, 0xe3) < 0 {
		return v
	}
	var b strings.Builder
	start := 0
	for i, r := range v {
		switch {
		case r == 0x3000:
			r = ' '
		case r >= 0xff01 && r <= 0xff5e:
			r -= 0xfee0
		default:
			continue
		}
		b.WriteString(v[start:i])
		b.WriteByte(byte(r))
		start = i + 3
	}
	if start == 0 {
		return v
	}
	b.WriteString(v[start:])
	return b.String()
}

func escapeUnit(v string) (rune, int) {
	if len(v) < 4 {
		return 0, 0
	}
	n := 6
	switch {
	case v[0] == '%' && (v[1] == 'u' || v[1] == 'U'), v[0] == '\\' && v[1] == 'u':
	case v[0] == '\\' && v[1] == 'x':
		n = 4
	default:
		return 0, 0
	}
	// Some byte encoders omit the leading zero on control characters.
	if strings.HasPrefix(v, "\\u00") && len(v) >= 5 &&
		(len(v) == 5 || !strings.ContainsRune("0123456789abcdefABCDEF", rune(v[5]))) {
		n = 5
	}
	if len(v) < n {
		return 0, 0
	}
	x, err := strconv.ParseUint(v[2:n], 16, 16)
	if err != nil {
		return 0, 0
	}
	return rune(x), n
}

func unescapeUnits(v string) string {
	if !strings.ContainsAny(v, "%\\") {
		return v
	}
	var b strings.Builder
	start := 0
	for i := 0; i < len(v); {
		if v[i] != '%' && v[i] != '\\' {
			i++
			continue
		}
		r, n := escapeUnit(v[i:])
		if n == 0 {
			i++
			continue
		}
		if utf16.IsSurrogate(r) {
			low, m := escapeUnit(v[i+n:])
			r = utf16.DecodeRune(r, low)
			if r == utf8.RuneError {
				i += n
				continue
			}
			n += m
		}
		b.WriteString(v[start:i])
		b.WriteRune(r)
		i += n
		start = i
	}
	if start == 0 {
		return v
	}
	b.WriteString(v[start:])
	return b.String()
}

func overlongASCII(v string) string {
	var b strings.Builder
	start := 0
	for i := 0; i+1 < len(v); i++ {
		a, c := v[i], v[i+1]
		if c&0xc0 != 0x80 {
			continue
		}
		var x byte
		switch {
		case a == 0xc0 || a == 0xc1:
			x = (a&1)<<6 | c&63
		case a == 0xe0 && c <= 0x81 && i+2 < len(v) && v[i+2]&0xc0 == 0x80:
			x = (c&1)<<6 | v[i+2]&63
		default:
			continue
		}
		b.WriteString(v[start:i])
		b.WriteByte(x)
		if a == 0xe0 {
			i++
		}
		i++
		start = i + 1
	}
	if start == 0 {
		return v
	}
	b.WriteString(v[start:])
	return b.String()
}

func utf16Text(v string) (string, bool) {
	if len(v) < 2 {
		return "", false
	}
	switch v[:2] {
	case "\xff\xfe", "\xfe\xff":
		end := len(v) &^ 1
		if end <= 2 {
			return "", false
		}
		return utf16Units([]byte(v[2:end]), v[0] == 0xff)
	}
	if len(v) < 6 || strings.IndexByte(v, 0) < 0 {
		return "", false
	}
	// A delimiter can leave half a code unit at either edge. Prefer the
	// stronger alignment, but still try the other if surrogates are invalid.
	first := v[:len(v)&^1]
	score, little := utf16ASCII(first)
	var other string
	var otherScore int
	var otherLittle bool
	if len(v)%2 != 0 && v[0] == 0 {
		other = v[1:]
		otherScore, otherLittle = utf16ASCII(other)
		if otherScore > score {
			first, other = other, first
			score, otherScore = otherScore, score
			little, otherLittle = otherLittle, little
		}
	}
	if score*5 < len(first)/2*3 {
		return "", false
	}
	text, ok := utf16Units([]byte(first), little)
	if !ok && otherScore*5 >= len(first)/2*3 {
		return utf16Units([]byte(other), otherLittle)
	}
	return text, ok
}

func utf16ASCII(v string) (int, bool) {
	le, be := 0, 0
	for i := 0; i < len(v); i += 2 {
		a, b := v[i], v[i+1]
		if a >= 32 && a <= 126 && b == 0 {
			le++
		}
		if b >= 32 && b <= 126 && a == 0 {
			be++
		}
	}
	return max(le, be), le > be
}

func utf16Units(data []byte, little bool) (string, bool) {
	var order binary.ByteOrder = binary.BigEndian
	if little {
		order = binary.LittleEndian
	}
	var b strings.Builder
	b.Grow(len(data) / 2)
	for len(data) >= 2 {
		r := rune(order.Uint16(data))
		data = data[2:]
		if utf16.IsSurrogate(r) {
			if len(data) < 2 {
				return "", false
			}
			r = utf16.DecodeRune(r, rune(order.Uint16(data)))
			data = data[2:]
			if r == utf8.RuneError {
				return "", false
			}
		}
		b.WriteRune(r)
	}
	return b.String(), len(data) == 0
}

var strictRaw64 = base64.RawStdEncoding.Strict()
var strictStd64 = base64.StdEncoding.Strict()
var strictURL64 = base64.URLEncoding.Strict()
var strictRawURL64 = base64.RawURLEncoding.Strict()

func baseDigit(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/'
}

// RFC 2152 uses unpadded Base64 of big-endian UTF-16. Scan each run
// once, even when a malformed run contains thousands of plus signs.
func utf7Syntax(v string) string {
	i := strings.IndexByte(v, '+')
	if i < 0 || !strings.Contains(v[i:], "-") {
		return v
	}
	var b strings.Builder
	start := 0
	syntax := false
	for i < len(v)-1 {
		if v[i] != '+' {
			i++
			continue
		}
		j := i + 1
		if v[j] == '-' {
			i += 2
			continue
		}
		for j < len(v) && baseDigit(v[j]) {
			j++
		}
		if j-i >= 4 && j-i-1 <= maxBase64 && j < len(v) && v[j] == '-' {
			data, err := strictRaw64.DecodeString(v[i+1 : j])
			if err == nil && len(data)%2 == 0 {
				if s, ok := utf16Units(data, false); ok {
					syntax = syntax || strings.ContainsAny(s, "<>'\"()/\\;${}")
					b.WriteString(strings.ReplaceAll(v[start:i], "+-", "+"))
					b.WriteString(s)
					start = j + 1
				}
			}
		}
		i = j
	}
	if !syntax {
		return v
	}
	b.WriteString(strings.ReplaceAll(v[start:], "+-", "+"))
	return b.String()
}

// Decode only one Base64 layer. Allow internal MIME line breaks only
// in full-length strict tokens. Small rejected IDs need no heap buffer.
func tryDecodeBase64(v string) (string, bool) {
	if len(v) < 8 {
		return "", false
	}
	v = strings.Trim(v, " \t")
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		v = strings.Trim(v[1:len(v)-1], " \t")
	}
	if len(v) < 8 || len(v) > maxBase64 {
		return "", false
	}
	wrapped := strings.ContainsAny(v, "\r\n")
	if wrapped {
		if strings.Trim(v, "\r\n") != v {
			return "", false
		}
		v = strings.ReplaceAll(strings.ReplaceAll(v, "\r", ""), "\n", "")
		if len(v) < 12 {
			return "", false
		}
	}
	if len(v)%4 == 1 {
		return "", false
	}
	padded := v[len(v)-1] == '='
	// Short tokens must contain complete quartets and decode to syntax.
	if (padded || len(v) < 12) && len(v)%4 != 0 {
		return "", false
	}
	urlSafe, space := false, false
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case baseDigit(c):
		case c == '-' || c == '_':
			urlSafe = true
		case c == ' ' && !wrapped:
			space = true
		case c == '=' && i >= len(v)-2:
		default:
			return "", false
		}
	}
	enc := strictRaw64
	if urlSafe {
		enc = strictRawURL64
		if padded {
			enc = strictURL64
		}
	} else if padded {
		enc = strictStd64
	}
	var buf [192]byte
	dst := buf[:]
	if n := enc.DecodedLen(len(v)); n > len(dst) {
		dst = make([]byte, n)
	}
	var n int
	var err error
	if space {
		src := []byte(v)
		for i, c := range src {
			if c == ' ' {
				src[i] = '+'
			}
		}
		n, err = enc.Decode(dst, src)
	} else {
		n, err = enc.Decode(dst, []byte(v))
	}
	if err != nil || n < 5 {
		return "", false
	}
	data := dst[:n]
	var plain string
	if bytes.IndexByte(data, 0) >= 0 || data[0] == 0xff && data[1] == 0xfe || data[0] == 0xfe && data[1] == 0xff {
		var ok bool
		if plain, ok = utf16Text(string(data)); !ok {
			return "", false
		}
	} else {
		if !utf8.Valid(data) {
			return "", false
		}
		plain = string(data)
	}
	if len(plain) < 5 || len(v) < 12 && !strings.ContainsAny(plain, "<>'\"();/\\${}=") {
		return "", false
	}
	if !printableText(plain) {
		return "", false
	}
	return plain, true
}

func printableText(text string) bool {
	for _, r := range text {
		if unicode.IsControl(r) && r != '\t' && r != '\r' && r != '\n' {
			return false
		}
	}
	return true
}

type extractStatus struct {
	complete       bool
	bodyTooLarge   bool
	bodyReadErr    bool
	bodyCompressed bool
	bodyMalformed  bool
	tooManyArgs    bool
}

type fieldInspector struct {
	visit  func(field)
	editor *editorScope
	extractStatus
}

// Keep the established URL/entity normalization for canonical evidence.
// All other interpretations, including descendants, can only veto an override.
func (s *fieldInspector) add(loc, key, v string) {
	f := field{Location: loc, Name: key, Value: v, canonical: true}
	if s.editor != nil {
		switch loc {
		case "query":
			f.editor = s.editor.match("query", key, v)
		case "form":
			f.editor = s.editor.match(s.editor.source, key, v)
		}
	}
	s.inspect(f)
	if (loc == "cookie" || loc == "header") && strings.Contains(v, "+") && strings.ContainsAny(v, "%&") {
		s.secondary(loc, key, strings.ReplaceAll(v, "+", " "))
	}
}
func (s *fieldInspector) secondary(loc, key, v string) {
	s.inspect(field{Location: loc, Name: key, Value: v})
}
func (s *fieldInspector) inspect(f field) {
	if f.Location == "xml" && s.editor != nil && !f.base64Decoded {
		f.editor = s.editor.xmlKind
	}
	if f.Location != "json" {
		f.Name = decode(f.Name)
		if !utf8.ValidString(f.Name) || strings.IndexByte(f.Name, 0) >= 0 {
			s.complete = false
		}
	}
	raw := f.Value
	// Plain alphanumeric data has no URL, entity or alternate text
	// interpretation. A complete Base64 token can still be significant.
	if asciiWord(raw) {
		s.visit(f)
		if len(raw) >= 8 && len(raw) <= maxBase64 {
			f.editor = noEditor
			f.canonical = false
			s.encoded(f)
		}
		return
	}
	normalized := decode(raw)
	if raw != normalized {
		original := f
		original.canonical = false
		s.visit(original)
	}
	f.Value = normalized
	s.visit(f)
	// A display document may include full-width prose punctuation.
	// The original and folded strings both passed the complete grammar
	// before the review began. No other alternate receives this evidence.
	if f.editor == displayDocument && raw == normalized {
		if folded := foldWide(raw); folded != raw {
			f.Value, f.canonical = folded, false
			s.visit(f)
			return
		}
	}
	f.editor = noEditor
	f.canonical = false
	s.encoded(f)
	// A raw UTF-16 stream must be read before URL or entity decoding.
	if raw != normalized && (strings.IndexByte(raw, 0) >= 0 || !utf8.ValidString(raw)) {
		s.complete = false
		if text, ok := utf16Text(raw); ok {
			alternate := f
			alternate.Value = text
			s.visit(alternate)
			s.encoded(alternate)
			s.alternates(alternate)
		}
	}
	s.alternates(f)
}

func (s *fieldInspector) alternateText(v string) string {
	invalid := !utf8.ValidString(v)
	if invalid || strings.IndexByte(v, 0) >= 0 {
		s.complete = false
		if text, ok := utf16Text(v); ok {
			v = text
		} else if invalid {
			v = overlongASCII(v)
		}
	}
	return utf7Syntax(foldWide(unescapeUnits(v)))
}

// Bound compound representations independently of the Base64 layer limit.
func (s *fieldInspector) alternates(f field) {
	for range 3 {
		v := s.alternateText(f.Value)
		if v == f.Value {
			return
		}
		f.Value = v
		s.visit(f)
		s.encoded(f)
		if next := decode(v); next != v {
			f.Value = next
			s.visit(f)
			s.encoded(f)
		}
	}
	// The last pass was still transforming text, so a deeper encoding
	// cannot safely be ruled out.
	s.complete = false
}

func (s *fieldInspector) encoded(f field) {
	s.inspectEncoded(f)
}

func (s *fieldInspector) inspectEncoded(f field) bool {
	if f.base64Decoded {
		return false
	}
	plain, ok := tryDecodeBase64(f.Value)
	if !ok {
		return false
	}
	f.base64Decoded = true
	f.Value = plain
	s.inspect(f)
	if strings.Contains(plain, "+") {
		f.Value = strings.ReplaceAll(plain, "+", " ")
		s.inspect(f)
	}
	return true
}

func (s *fieldInspector) params(loc, raw string, add func(string, string, string)) {
	// Inspect the envelope before a literal delimiter splits a code unit.
	// Split decoded text only once, even if it contains more escape markers.
	if len(raw) <= maxBody && (strings.IndexByte(raw, 0) >= 0 || strings.Contains(raw, "%00") || escapedUTF16BOM(raw)) {
		if strings.IndexByte(raw, 0) >= 0 {
			s.utf16Params(loc, raw)
		}
		s.escapedParams(loc, raw)
	}
	s.splitParams(loc, raw, add)
}

func (s *fieldInspector) escapedParams(loc, raw string) {
	intact, err := url.PathUnescape(raw)
	if err != nil || intact == raw {
		return
	}
	s.utf16Params(loc, intact)
	if strings.Contains(raw, "+") {
		if spaced, err := url.QueryUnescape(raw); err == nil {
			s.utf16Params(loc, spaced)
		}
	}
}

func (s *fieldInspector) utf16Params(loc, raw string) {
	if text, ok := utf16Text(raw); ok {
		s.complete = false
		s.secondary(loc, "", text)
		if strings.Contains(text, "=") {
			s.splitParams(loc, text, s.secondary)
		}
	}
}

func escapedUTF16BOM(raw string) bool {
	for len(raw) >= 6 {
		i := strings.IndexByte(raw, '%')
		if i < 0 || i+6 > len(raw) {
			break
		}
		if strings.EqualFold(raw[i:i+6], "%ff%fe") || strings.EqualFold(raw[i:i+6], "%fe%ff") {
			return true
		}
		raw = raw[i+1:]
	}
	return false
}

func (s *fieldInspector) splitParams(loc, raw string, add func(string, string, string)) {
	// Copy the unchanged prefix only when a pair actually needs reassembly.
	var joined strings.Builder
	multi := len(raw) <= maxBody && strings.Contains(raw, "&")
	anyBase64 := false
	var display *documentProof
	offset, copied := 0, 0
	for pair := range strings.SplitSeq(raw, "&") {
		start := offset
		offset += len(pair) + 1
		if pair == "" {
			continue
		}
		k, v, hasEq := strings.Cut(pair, "=")
		// HTML-escaped links can reach the wire literally. After splitting
		// on '&', scanning "amp;time" alone invents a shell command. Only
		// consume an entity at a real query boundary before a plain name=.
		if loc == "query" && start > 0 && hasEq && len(k) > 4 &&
			(k[:4] == "amp;" || k[:4] == "AMP;") && asciiWord(k[4:]) {
			k = k[4:]
			// Upstream parsers may disagree on the name. This inspection
			// must not authorize an override of another engine's verdict.
			s.complete = false
		}
		if v == "" || v == "=" || strings.EqualFold(v, "%3D") {
			f := field{Location: loc, Value: pair}
			s.encoded(f)
			if strings.Contains(pair, "%") {
				if intact, err := url.PathUnescape(pair); err == nil {
					f.Value = intact
					s.encoded(f)
				}
			}
		}
		key, e := url.QueryUnescape(k)
		if e != nil {
			s.complete = false
			key = k
		}
		value, e := url.QueryUnescape(v)
		if e != nil {
			s.complete = false
			value = v
		}
		candidate := value
		if strings.Contains(v, "+") {
			if intact, err := url.PathUnescape(v); err == nil {
				// Preserve literal plus only for carriers which use it as data.
				// Ordinary form prose must retain its space separators.
				if text := utf7Syntax(intact); text != intact {
					s.secondary(loc, key, text)
					candidate = text
				}
				if strings.IndexByte(intact, 0) >= 0 || !utf8.ValidString(intact) {
					s.secondary(loc, key, intact)
				} else if intact != value {
					if s.inspectEncoded(field{Location: loc, Name: key, Value: intact}) {
						candidate = intact
					}
				}
			}
		}
		if strings.Contains(value, "+") && (strings.Contains(v, "%2B") || strings.Contains(v, "%2b")) {
			s.secondary(loc, key, strings.ReplaceAll(value, "+", " "))
		}
		if strings.Contains(value, "%") && value != v {
			s.visit(field{Location: loc, Name: key, Value: v})
		}
		add(loc, key, value)

		if !hasEq || len(pair) > maxBody {
			continue
		}
		if len(v) < 8 && asciiWord(v) && asciiWord(key) {
			continue
		}
		decoded, from64 := s.paramText(candidate)
		if !from64 && decoded == value && (asciiWord(key) || simpleKey.MatchString(key)) {
			continue
		}
		key = decode(key)
		if len(key)+1+len(decoded) > maxBody {
			continue
		}
		view := key + "=" + decoded
		joinedField := field{Location: loc, Value: view, base64Decoded: from64}
		// A folded action may appear again in its key/value pair and,
		// with adjacent metadata, in the entire assembled form.
		if !from64 && loc == "form" && s.editor != nil && !s.editor.invalid && s.editor.document != nil {
			d := s.editor.document
			if d.kind == displayDocument && d.path == key && d.value == value && decoded == foldWide(value) {
				joinedField.editor = displayDocument
				display = d
			}
		}
		s.visit(joinedField)
		if multi {
			if copied == 0 {
				joined.Grow(len(raw))
			}
			joined.WriteString(raw[copied:start])
			joined.WriteString(view)
			copied = start + len(pair)
			anyBase64 = anyBase64 || from64
		}
	}
	if copied > 0 && joined.Len()+len(raw)-copied <= maxBody {
		joined.WriteString(raw[copied:])
		f := field{Location: loc, Value: joined.String(), base64Decoded: anyBase64}
		if display != nil && !anyBase64 && !s.editor.invalid && display.repeatedDisplay(f.Value) {
			f.editor = displayDocument
		}
		s.inspect(f)
	}
}

// Follow the same bounded text transformations for the assembled view.
// A decoded token must never be interpreted as another Base64 layer.
func (s *fieldInspector) paramText(v string) (string, bool) {
	v = decode(v)
	from64 := false
	for pass := 0; ; pass++ {
		if !from64 {
			if plain, ok := tryDecodeBase64(v); ok {
				v, from64 = decode(plain), true
			}
		}
		if pass == 3 {
			break
		}
		next := s.alternateText(v)
		if next == v {
			break
		}
		v = decode(next)
	}
	return v, from64
}

func asciiWord(v string) bool {
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func (s *fieldInspector) segments(path string) {
	for seg := range strings.SplitSeq(path, "/") {
		if seg == "" {
			continue
		}
		if len(seg) < 12 && asciiWord(seg) {
			continue
		}
		s.secondary("path", "", seg)
	}
}

// Stream candidates so large arrays and duplicate JSON keys need no field map.
// False means inspection was incomplete and cannot authorize a CRS override.
func extract(r *http.Request, visit func(field)) bool {
	return extractWithStatus(r, visit, false).complete
}

// Incomplete evidence (e.g. a file upload) is enough to veto a CRS override,
// but only specific inspection failures warrant a standalone protocol verdict.
func extractWithStatus(r *http.Request, visit func(field), limitArgs bool) extractStatus {
	return extractWithEditors(r, visit, limitArgs, nil)
}

const maxArgs = 1000

func extractWithEditors(r *http.Request, visit func(field), limitArgs bool, editors *editorScope) extractStatus {
	if r == nil || r.URL == nil {
		return extractStatus{}
	}
	s := fieldInspector{visit: visit, editor: editors}
	s.complete = true
	queryArgs := 0
	if limitArgs {
		if r.URL.RawQuery != "" {
			queryArgs = strings.Count(r.URL.RawQuery, "&") + 1
		}
		if _, wire, _ := strings.Cut(r.RequestURI, "?"); wire != "" && wire != r.URL.RawQuery {
			queryArgs = max(queryArgs, strings.Count(wire, "&")+1)
		}
		if queryArgs > maxArgs {
			return extractStatus{tooManyArgs: true}
		}
	}
	s.add("path", "", r.URL.Path)
	s.segments(r.URL.Path)
	if raw := r.URL.RawPath; raw != "" && raw != r.URL.Path {
		if path, err := url.PathUnescape(raw); err != nil || path != r.URL.Path {
			s.complete = false
		}
		s.secondary("path", "", raw)
		s.segments(raw)
	}
	s.params("query", r.URL.RawQuery, s.add)
	if r.Host != "" {
		s.add("header", "Host", r.Host)
	}
	for k, vs := range r.Header {
		for _, v := range vs {
			s.add("header", k, v)
			if strings.EqualFold(k, "Cookie") {
				// Entity terminators can look like cookie separators. Keep
				// the original split below as the only canonical evidence.
				if strings.Contains(v, "+") && strings.Contains(v, "&") {
					if text := html.UnescapeString(v); text != v {
						for pair := range strings.SplitSeq(text, ";") {
							if name, val, ok := strings.Cut(pair, "="); ok && strings.Contains(val, "+") {
								val = strings.Trim(strings.TrimSpace(val), "\"")
								s.secondary("cookie", strings.TrimSpace(name), strings.ReplaceAll(val, "+", " "))
							}
						}
					}
				}
				for pair := range strings.SplitSeq(v, ";") {
					if name, val, ok := strings.Cut(pair, "="); ok {
						val = strings.TrimSpace(val)
						if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
							val = val[1 : len(val)-1]
						}
						s.add("cookie", strings.TrimSpace(name), val)
					} else {
						s.complete = false
					}
				}
			}
		}
	}
	return s.inspectBody(r, limitArgs, queryArgs)
}

// Body reinspection uses the same capture, limits and decoder as the
// initial scan. Header, cookie and path fields cannot supply a body binding.
func (s *fieldInspector) inspectBody(r *http.Request, limitArgs bool, queryArgs int) extractStatus {
	editors := s.editor
	var data []byte
	var err error
	if r.Body != nil && r.Body != http.NoBody {
		data, err = capture(r)
	}
	limit := inspectionLimit(r)
	s.bodyTooLarge = len(data) > limit || r.ContentLength > int64(limit)
	s.bodyReadErr = err != nil || r.ContentLength > 0 && int64(len(data)) != r.ContentLength
	encoded := false
	for _, encoding := range r.Header.Values("Content-Encoding") {
		encoded = encoded || encoding != ""
	}
	s.bodyCompressed = encoded && (len(data) > 0 || r.ContentLength > 0)
	if s.bodyReadErr || s.bodyTooLarge || encoded {
		s.complete = false
	}
	if len(data) == 0 {
		return s.extractStatus
	}
	data = data[:min(limit, len(data))]
	media, opts, err := bodyMediaType(r.Header.Get("Content-Type"))
	if editors != nil {
		if len(data) > editorEnvelopeLimit || err != nil || !editorMedia(r.Header.Get("Content-Type"), media, opts) || bytes.IndexByte(data, 0) >= 0 {
			editors.invalid = true
		} else {
			switch {
			case media == "application/x-www-form-urlencoded":
				editors.source = "form"
				editors.invalid = editors.invalid || bytes.IndexByte(data, ';') >= 0
			case media == "multipart/form-data":
				editors.source = "multipart"
				if !unambiguousMultipart(data, opts["boundary"]) {
					editors.invalid = true
				}
			case (media == "application/json" || strings.HasSuffix(media, "+json")) && editors.hasSource("json"):
				editors.source = "json"
			}
		}
	}
	if types := r.Header.Values("Content-Type"); err != nil || !strings.Contains(media, "/") || len(types) > 1 {
		s.complete = false
		s.bodyMalformed = len(types) > 0
	}
	if !utf8.Valid(data) {
		s.complete = false
	}
	if limitArgs && media == "application/x-www-form-urlencoded" && !encoded && queryArgs+bytes.Count(data, []byte("&"))+1 > maxArgs {
		s.complete, s.tooManyArgs = false, true
		return s.extractStatus
	}
	// A form may contain either one binary value or an entire UTF-16
	// envelope. Keep both interpretations, but never reinterpret an upload
	// based on the NUL distribution of its file contents.
	if media != "multipart/form-data" && (bytes.IndexByte(data, 0) >= 0 || data[0] == 0xff || data[0] == 0xfe) {
		if text, ok := utf16Text(string(data)); ok {
			s.complete = false
			if media == "application/x-www-form-urlencoded" {
				s.secondary("form", "", text)
				s.splitParams("form", text, s.secondary)
				s.escapedParams("form", string(data))
				s.splitParams("form", string(data), s.secondary)
			} else {
				s.body(media, opts["boundary"], []byte(text), false)
				s.visit(field{Location: "form", Value: string(data), private: true})
			}
			return s.extractStatus
		}
	}
	s.body(media, opts["boundary"], data, true)
	return s.extractStatus
}

// The standard MIME parser allocates a parameter map even for a bare
// type. Only exact, parameter-free, lowercase tokens can skip that work.
func bodyMediaType(raw string) (string, map[string]string, error) {
	switch raw {
	case "application/json", "application/x-www-form-urlencoded", "application/xml", "text/xml", "text/plain":
		return raw, nil, nil
	default:
		return mime.ParseMediaType(raw)
	}
}

func (s *fieldInspector) body(media, boundary string, data []byte, canonical bool) {
	add := s.add
	if !canonical {
		add = s.secondary
	}
	switch {
	case media == "application/x-www-form-urlencoded":
		s.params("form", string(data), add)
	case media == "application/json" || strings.HasSuffix(media, "+json"):
		if !s.inspectJSON(data, canonical) {
			s.complete = false
			s.bodyMalformed = true
			s.inspect(field{Location: "json", Value: string(data), private: true})
		}
	case media == "multipart/form-data":
		if boundary == "" {
			s.complete, s.bodyMalformed = false, true
			s.secondary("form", "", string(data))
			return
		}
		m := multipart.NewReader(bytes.NewReader(data), boundary)
		for {
			p, e := m.NextPart()
			if e == io.EOF {
				break
			}
			if e != nil {
				s.complete, s.bodyMalformed = false, true
				return
			}
			name := p.FormName()
			if name == "" {
				s.complete, s.bodyMalformed = false, true
			}
			// FileName returns only the basename. Preserve directory components
			// from Content-Disposition as a separate view as well.
			file := p.FileName()
			_, attrs, parseErr := mime.ParseMediaType(p.Header.Get("Content-Disposition"))
			if parseErr != nil {
				s.complete, s.bodyMalformed = false, true
			}
			if supplied, hasFile := attrs["filename"]; hasFile || file != "" {
				s.complete = false
				add("form", name, file)
				if supplied != "" && (supplied != file || strings.ContainsAny(supplied, "\\:%&") || strings.Contains(supplied, "..")) {
					// Preserve the transport role independently of the form field name.
					s.secondary("upload", name, supplied)
				}
				if ct := p.Header.Get("Content-Type"); ct != "" {
					s.secondary("form", name, ct)
				}
				b, err := io.ReadAll(io.LimitReader(p, 4096))
				if err != nil {
					s.bodyMalformed = true
					return
				}
				if len(b) > 0 && utf8.Valid(b) && printableText(string(b)) {
					s.secondary("form", name, string(b))
				}
				continue
			}
			b, e := io.ReadAll(p)
			if e != nil {
				s.complete, s.bodyMalformed = false, true
				return
			}
			add("form", name, string(b))
		}
	default:
		raw := string(data)
		trimmed := strings.TrimSpace(raw)
		if (media == "application/xml" || media == "text/xml" || strings.HasSuffix(media, "+xml")) && strings.HasPrefix(strings.TrimPrefix(trimmed, "\ufeff"), "<") {
			// Keep the entire envelope for markup and declarations. Never
			// allow an XML field to explain an ARGS match.
			var kind editorKind
			if canonical && s.editor != nil {
				kind = s.editor.bindXML(raw)
				s.editor.xmlKind = kind
			}
			s.complete = s.complete && kind != noEditor
			s.inspect(field{Location: "form", Value: raw, canonical: canonical, private: true, editor: kind, xmlEnvelope: true})
			s.xmlFields(data)
			return
		}
		s.complete = false
		add("form", "", raw)
		if len(trimmed) > 0 && !strings.ContainsRune("<{[", rune(trimmed[0])) && strings.Contains(raw, "=") {
			s.params("form", raw, s.secondary)
		}
	}
}
