package coraza

import (
	"strings"
)

// normalizeURI peels at most two extra layers off nested percent escapes.
// Coraza decodes the last layer. Keeping that layer intact is important:
// %2526 must stay inside the original parameter, not start a new one. Only
// inspect a private string, never rewrite what the origin receives.
func normalizeURI(uri string) (string, bool) {
	if !strings.Contains(uri, "%") && !strings.ContainsRune(uri, 0) {
		return uri, false
	}
	for range 2 {
		if !strings.Contains(uri, "%25") {
			break
		}
		var dst strings.Builder
		start := 0
		for i := 0; i < len(uri); {
			offset := strings.Index(uri[i:], "%25")
			if offset < 0 {
				break
			}
			i += offset
			hi, n := hexDigit(uri[i+3:])
			lo, m := hexDigit(uri[i+3+n:])
			if n == 0 || m == 0 {
				i += 3
				continue
			}
			if start == 0 {
				dst.Grow(len(uri))
			}
			dst.WriteString(uri[start : i+1])
			dst.WriteByte(hi)
			dst.WriteByte(lo)
			i += 3 + n + m
			start = i
		}
		if start == 0 {
			break
		}
		dst.WriteString(uri[start:])
		uri = dst.String()
	}
	return uri, strings.Contains(uri, "%00") || strings.ContainsRune(uri, 0)
}

// A nested escape may also encode either digit, as in %25%33%43.
func hexDigit(s string) (byte, int) {
	if len(s) == 0 {
		return 0, 0
	}
	b, size := s[0], 1
	if b == '%' && len(s) >= 3 && s[1] >= '3' && s[1] <= '6' && s[2] >= '0' && s[2] <= '9' {
		b, size = (s[1]-'0')*16+s[2]-'0', 3
	}
	if b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F' {
		return b, size
	}
	return 0, 0
}
