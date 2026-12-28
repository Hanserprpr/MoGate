package proxy

import (
	"context"
	"crypto/md5" // JA3's wire identifier, never used for authentication.
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/cryptobyte"
	"mogate/internal/engine"
	"mogate/internal/model"
)

// Pass the very same bytes to crypto/tls while collecting the first handshake.
// Never read in Accept or ConnContext: a stalled peer must not serialize accepts.
// A hello may span several records and a single Read may span record boundaries.
type helloConn struct {
	net.Conn
	detectPlain        bool
	plain              []byte
	fp                 engine.TLSFingerprint
	header             [5]byte
	headerN, remaining int
	data               []byte
	done               bool
}

func fingerprintContext(ctx context.Context, c net.Conn) context.Context {
	if fc, ok := c.(*framedTLS); ok {
		c = fc.tlsConn
	}
	if tc, ok := c.(*tls.Conn); ok {
		if h, ok := tc.NetConn().(*helloConn); ok {
			return engine.WithTLSFingerprint(ctx, &h.fp)
		}
	}
	return ctx
}

func (c *helloConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	// crypto/tls can read past the record header. Keep the initial bytes
	// only for possible HTTP requests, never a second copy of ClientHello.
	if c.detectPlain && n > 0 {
		if len(c.plain) == 0 && (p[0] < 'A' || p[0] > 'Z') {
			c.detectPlain = false
		} else {
			c.plain = append(c.plain, p[:n]...)
			if len(c.plain) >= 5 {
				c.detectPlain = false
			}
		}
	}
	if !c.done && c.capture(p[:n]) {
		c.data = nil
		c.done = true
	}
	return n, err
}

func (c *helloConn) capture(p []byte) bool {
	const maxHello = (64 << 10) + 4
	for len(p) > 0 {
		if c.remaining == 0 {
			n := copy(c.header[c.headerN:], p)
			c.headerN += n
			p = p[n:]
			if c.headerN < len(c.header) {
				return false
			}
			c.headerN = 0
			c.remaining = int(binary.BigEndian.Uint16(c.header[3:]))
			if c.header[0] != 22 || c.remaining == 0 || c.remaining > 16384 {
				return true
			}
		}
		n := min(len(p), c.remaining, maxHello-len(c.data))
		c.data = append(c.data, p[:n]...)
		c.remaining -= n
		p = p[n:]
		if len(c.data) >= 4 {
			size := 4 + int(binary.BigEndian.Uint32(c.data[:4])&0xffffff)
			if c.data[0] != 1 || size > maxHello {
				return true
			}
			if len(c.data) >= size {
				c.fp = parseClientHello(c.data[4:size])
				return true
			}
		}
	}
	return false
}

func grease(v uint16) bool {
	return byte(v) == byte(v>>8) && v&0xf == 0xa
}

func codes(s cryptobyte.String) []uint16 {
	var out []uint16
	var v uint16
	for s.ReadUint16(&v) {
		if !grease(v) {
			out = append(out, v)
		}
	}
	return out
}

// JA3 uses the legacy version and wire order. JA4 uses supported_versions,
// sorted ciphers and extensions, and the original order of signature schemes.
// https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md
func parseClientHello(s cryptobyte.String) (fp engine.TLSFingerprint) {
	var legacy uint16
	var skip, suites, extensions cryptobyte.String
	if !s.ReadUint16(&legacy) || !s.Skip(32) || !s.ReadUint8LengthPrefixed(&skip) ||
		!s.ReadUint16LengthPrefixed(&suites) || len(suites)%2 != 0 || !s.ReadUint8LengthPrefixed(&skip) ||
		(!s.Empty() && !s.ReadUint16LengthPrefixed(&extensions)) || !s.Empty() {
		return
	}
	ciphers := codes(suites)
	version, sni, alpn := legacy, "i", "00"
	var exts, groups, points, sigs []uint16
	for !extensions.Empty() {
		var typ uint16
		var val, list cryptobyte.String
		if !extensions.ReadUint16(&typ) || !extensions.ReadUint16LengthPrefixed(&val) {
			return
		}
		if grease(typ) {
			continue
		}
		exts = append(exts, typ)
		switch typ {
		case 0:
			sni = "d"
		case 10, 13:
			if !val.ReadUint16LengthPrefixed(&list) || !val.Empty() || len(list)%2 != 0 {
				return
			}
			if typ == 10 {
				groups = codes(list)
			} else {
				sigs = codes(list)
			}
		case 11:
			if !val.ReadUint8LengthPrefixed(&list) || !val.Empty() {
				return
			}
			for _, v := range list {
				points = append(points, uint16(v))
			}
		case 16:
			var first cryptobyte.String
			if val.ReadUint16LengthPrefixed(&list) && list.ReadUint8LengthPrefixed(&first) && len(first) > 0 {
				a, b := first[0], first[len(first)-1]
				if !asciiAlnum(a) || !asciiAlnum(b) {
					const digits = "0123456789abcdef"
					a, b = digits[a>>4], digits[b&15]
				}
				alpn = string([]byte{a, b})
			}
		case 43:
			if !val.ReadUint8LengthPrefixed(&list) || !val.Empty() || len(list)%2 != 0 {
				return
			}
			version = 0
			for _, v := range codes(list) {
				version = max(version, v)
			}
		}
	}
	raw := strconv.Itoa(int(legacy)) + "," + decimalList(ciphers) + "," + decimalList(exts) + "," + decimalList(groups) + "," + decimalList(points)
	digest := md5.Sum([]byte(raw))
	fp.JA3 = hex.EncodeToString(digest[:])
	versions := map[uint16]string{0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3", 2: "s2"}
	v := versions[version]
	if v == "" {
		v = "00"
	}
	count := len(exts)
	exts = slices.DeleteFunc(exts, func(x uint16) bool { return x == 0 || x == 16 })
	slices.Sort(exts)
	slices.Sort(ciphers)
	fp.JA4 = fmt.Sprintf("t%s%s%02d%02d%s_%s_%s", v, sni, min(99, len(ciphers)), min(99, count), alpn, ja4Hash(ciphers, nil), ja4Hash(exts, sigs))
	return
}

func asciiAlnum(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

func decimalList(ids []uint16) string {
	b := make([]byte, 0, len(ids)*6)
	for i, v := range ids {
		if i != 0 {
			b = append(b, '-')
		}
		b = strconv.AppendUint(b, uint64(v), 10)
	}
	return string(b)
}

func ja4Hash(ids, sigs []uint16) string {
	if len(ids) == 0 {
		return "000000000000"
	}
	b := make([]byte, 0, 5*(len(ids)+len(sigs)))
	for _, list := range [][]uint16{ids, sigs} {
		if len(b) > 0 && len(list) > 0 {
			b = append(b, '_')
		}
		for i, id := range list {
			if i != 0 {
				b = append(b, ',')
			}
			b = hex.AppendEncode(b, []byte{byte(id >> 8), byte(id)})
		}
	}
	digest := sha256.Sum256(b)
	return hex.EncodeToString(digest[:6])
}

// Client signatures are advisory: versions and underlying TLS libraries
// vary, and a user agent can be forged. Never use these labels for trust.
var knownJA3 = map[string]string{
	"725543c78edf669194c11dc7a039b56e": "go-http-client",
	"f80d3d09f61892c5846c854dd84ac403": "python-requests",
	"07ff1e545ef8ab3fcf8a4dc9272221c2": "python-requests",
	"4f2655722e37c542ebeaf1eed48cbbbb": "curl",
}

func attachFingerprint(r *http.Request, event *model.AttackEvent) {
	fp := engine.Fingerprint(r)
	event.JA3Hash, event.JA4 = fp.JA3, fp.JA4
	ua := strings.ToLower(clip(r.UserAgent(), 512))
	for _, bot := range []string{"sqlmap", "nikto", "python-requests", "python-urllib3", "curl", "go-http-client"} {
		if strings.HasPrefix(ua, bot+"/") || strings.Contains(ua, "("+bot) || strings.HasPrefix(ua, bot+" ") || ua == bot {
			event.BotFingerprint = bot
			return
		}
	}
	event.BotFingerprint = knownJA3[fp.JA3]
}
