package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"mogate/internal/engine"
	"mogate/internal/model"
)

// Native cleartext gRPC uses HTTP/2 prior knowledge (h2c) at both ends.
// Keep HTTP/1.1 clients and ordinary REST traffic on the shared transport.
type grpcTransport struct{ normal, h2c http.RoundTripper }

func (t grpcTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.ProtoMajor == 2 && r.URL.Scheme == "http" && engine.IsGRPC(r) && !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/grpc-web") {
		return t.h2c.RoundTrip(r)
	}
	return t.normal.RoundTrip(r)
}

const grpcLimit = 1 << 20

func (m *Manager) inspectProtocols(site model.Site, r *http.Request, ip string) model.Verdict {
	// The normal pipeline has already inspected this handshake when CRS
	// is active. Apply the lightweight detector on sites without CRS too.
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") && (!site.Engines.Coraza || m.pipeline.CorazaRuleCount() == 0) {
		var handshake strings.Builder
		handshake.WriteString(r.URL.RequestURI())
		for name, values := range r.Header {
			for _, value := range values {
				handshake.WriteString("\n" + name + ": " + value)
			}
		}
		if v := m.pipeline.InspectPayload(site, r, ip, handshake.String()); v.Action != "" {
			v.Engine, v.AttackType = "wsgrpc", "WSAttack"
			return v
		}
	}
	return m.inspectGRPC(site, r, ip)
}

func (m *Manager) inspectGRPC(site model.Site, r *http.Request, ip string) model.Verdict {
	if !engine.IsGRPC(r) || r.Body == nil || r.Body == http.NoBody {
		return model.Verdict{}
	}
	invalid := func(code int) model.Verdict {
		return model.Verdict{Engine: "wsgrpc", AttackType: "GRPCProtocol", Action: "block", RuleID: "grpc-framing", RuleMsg: "Invalid or oversized gRPC payload", StatusCode: code}
	}
	tooLarge := func(reason string, read int64) model.Verdict {
		v := invalid(http.StatusRequestEntityTooLarge)
		v.RuleMsg = model.BodyLimitMessage(reason, r.ContentLength, read, grpcLimit)
		return v
	}
	if r.ContentLength > grpcLimit {
		return tooLarge("gRPC 请求体总量超限", 0)
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, grpcLimit+1))
	r.Body = replay{io.MultiReader(bytes.NewReader(raw), r.Body), r.Body}
	if err != nil {
		return invalid(http.StatusBadRequest)
	}
	if len(raw) > grpcLimit {
		return tooLarge("gRPC 请求体总量超限", int64(len(raw)))
	}
	var text strings.Builder
	budget := grpcLimit
	for len(raw) > 0 {
		if len(raw) < 5 || raw[0] > 1 {
			return invalid(http.StatusBadRequest)
		}
		n := binary.BigEndian.Uint32(raw[1:5])
		if uint64(n) > uint64(len(raw)-5) {
			return invalid(http.StatusBadRequest)
		}
		compressed := raw[0] == 1
		data := raw[5 : 5+n]
		raw = raw[5+n:]
		if compressed {
			if !strings.EqualFold(r.Header.Get("Grpc-Encoding"), "gzip") {
				return invalid(http.StatusUnsupportedMediaType)
			}
			z, err := gzip.NewReader(bytes.NewReader(data))
			if err != nil {
				return invalid(http.StatusBadRequest)
			}
			data, err = io.ReadAll(io.LimitReader(z, int64(budget)+1))
			z.Close()
			if err != nil {
				return invalid(http.StatusBadRequest)
			}
		}
		budget -= len(data)
		if budget < 0 {
			return tooLarge("gRPC 解码后消息累计超限", int64(grpcLimit-budget))
		}
		// Protobuf control bytes and invalid UTF-8 delimit printable runs.
		// Keep each message separate without creating a transaction per field.
		space := true
		for len(data) > 0 {
			ch, size := utf8.DecodeRune(data)
			data = data[size:]
			if ch == utf8.RuneError && size == 1 || !unicode.IsPrint(ch) {
				if !space {
					text.WriteByte(' ')
				}
				space = true
				continue
			}
			text.WriteRune(ch)
			space = false
		}
		if !space {
			text.WriteByte(' ')
		}
	}
	if v := m.pipeline.InspectPayload(site, r, ip, text.String()); v.Action != "" {
		v.Engine, v.AttackType, v.StatusCode = "wsgrpc", "GRPCAttack", http.StatusForbidden
		v.MatchedPayload = ""
		return v
	}
	return model.Verdict{}
}

type webSocketWriter struct {
	http.ResponseWriter
	blocked atomic.Bool
	inspect func(string) bool
}

func (m *Manager) wrapWebSocket(w http.ResponseWriter, r *http.Request, site model.Site, state *requestState) *webSocketWriter {
	ws := &webSocketWriter{ResponseWriter: w}
	ws.inspect = func(value string) bool {
		v := m.pipeline.InspectPayload(site, r, state.ip, value)
		if v.Action == "" {
			return false
		}
		block := site.Mode == "protect"
		e := model.AttackEvent{
			ID: model.NewID("evt"), Timestamp: time.Now().UTC(), SiteID: site.ID, SiteName: site.Name,
			ClientIP: state.ip, Method: r.Method, Host: r.Host, URI: safeURI(r.URL),
			Engine: "wsgrpc", AttackType: "WSAttack", RuleID: v.RuleID, RuleMsg: v.RuleMsg,
			StatusCode: http.StatusSwitchingProtocols, Action: "observed",
		}
		if block {
			ws.blocked.Store(true)
			e.Action = "blocked"
			e.StatusCode = 1008
		}
		attachFingerprint(r, &e)
		publishEvent(state.sink, &e)
		state.eventID.Store(&e.ID)
		return block
	}
	return ws
}
func (w *webSocketWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *webSocketWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	// Preserve any frames already buffered alongside the HTTP handshake.
	return &wsConn{Conn: conn, src: rw.Reader, inspect: w.inspect}, rw, nil
}

// The reverse proxy reads this connection in its existing client-to-origin
// copy goroutine. Only text is buffered. Control and binary frames stream.
type wsConn struct {
	net.Conn
	src       io.Reader
	inspect   func(string) bool
	pending   []byte
	remaining int64
	fragment  byte
	text      []byte
	frames    []byte
}

func (c *wsConn) reject(code uint16) error {
	c.SetWriteDeadline(time.Now().Add(time.Second))
	c.Write([]byte{0x88, 2, byte(code >> 8), byte(code)})
	return errors.New("websocket policy violation")
}

func (c *wsConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(c.pending) == 0 {
		if c.remaining > 0 {
			n, err := c.src.Read(p[:min(int64(len(p)), c.remaining)])
			c.remaining -= int64(n)
			return n, err
		}
		if err := c.frame(); err != nil {
			return 0, err
		}
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func (c *wsConn) frame() error {
	var h [14]byte
	if _, err := io.ReadFull(c.src, h[:2]); err != nil {
		return err
	}
	fin, opcode := h[0]&128 != 0, h[0]&15
	if h[0]&0x70 != 0 || h[1]&128 == 0 {
		return c.reject(1002)
	}
	length := int64(h[1] & 127)
	off := 2
	switch length {
	case 126:
		off += 2
	case 127:
		off += 8
	}
	if _, err := io.ReadFull(c.src, h[2:off+4]); err != nil {
		return err
	}
	switch length {
	case 126:
		length = int64(binary.BigEndian.Uint16(h[2:]))
	case 127:
		length = int64(binary.BigEndian.Uint64(h[2:]))
	}
	if length < 0 {
		return c.reject(1002)
	}
	kind := opcode
	switch opcode {
	case 0:
		if c.fragment == 0 {
			return c.reject(1002)
		}
		kind = c.fragment
	case 1, 2:
		if c.fragment != 0 {
			return c.reject(1002)
		}
	case 8, 9, 10:
		if !fin || length > 125 {
			return c.reject(1002)
		}
	default:
		return c.reject(1002)
	}
	if kind < 8 {
		c.fragment = kind
		if fin {
			c.fragment = 0
		}
	}
	if kind != 1 {
		c.pending = h[:off+4]
		c.remaining = length
		return nil
	}
	// Hold all text fragments until FIN, so even a partial malicious
	// message never reaches the origin. Bound empty-fragment overhead too.
	if length > int64((64<<10)-len(c.text)) || int64(len(c.frames)+off+4)+length > 512<<10 {
		return c.reject(1009)
	}
	c.frames = append(c.frames, h[:off+4]...)
	offset := len(c.frames)
	c.frames = append(c.frames, make([]byte, int(length))...)
	data := c.frames[offset:]
	if _, err := io.ReadFull(c.src, data); err != nil {
		return err
	}
	for i, b := range data {
		c.text = append(c.text, b^h[off+i%4])
	}
	if fin {
		if !utf8.Valid(c.text) {
			return c.reject(1007)
		}
		if c.inspect(string(c.text)) {
			return c.reject(1008)
		}
		c.pending = c.frames
		c.frames, c.text = c.frames[:0], c.text[:0]
		if cap(c.frames) > 8192 {
			c.frames, c.text = nil, nil
		}
	}
	return nil
}
