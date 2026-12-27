package proxy

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
)

const maxProxyHeaderBytes = 64 << 10

type framedTLS struct {
	*framingConn
	tlsConn *tls.Conn
}

func (c *framedTLS) ConnectionState() tls.ConnectionState { return c.tlsConn.ConnectionState() }

func framingState(conn net.Conn, state http.ConnState) {
	if state == http.StateHijacked {
		if c, ok := conn.(interface{ stopFraming() }); ok {
			c.stopFraming()
		}
	}
}

type wirePhase uint8

const (
	requestLine wirePhase = iota
	headerLine
	chunkLine
	trailers
)

// Only expose bytes up to the current framing boundary. In particular,
// pipelined headers must not enter net/http's buffer as part of a body,
// and bytes after a WebSocket handshake belong to the hijacker.
type framingConn struct {
	net.Conn
	reader              *bufio.Reader
	raw                 atomic.Bool
	phase               wirePhase
	line                []byte
	remaining           uint64
	length              uint64
	hasCL, hasTE        bool
	legacy, continuedCL bool
	rejected            error
}

func newFramingConn(c net.Conn) *framingConn {
	return &framingConn{Conn: c, reader: bufio.NewReader(c)}
}

func (c *framingConn) stopFraming() { c.raw.Store(true) }

var errFraming = errors.New("invalid HTTP request framing")

func (c *framingConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.raw.Load() {
		return c.reader.Read(p)
	}
	if c.rejected != nil {
		return 0, c.rejected
	}
	if c.remaining > 0 {
		n, err := c.reader.Read(p[:min(uint64(len(p)), c.remaining)])
		c.remaining -= uint64(n)
		return n, err
	}
	// Never wait for a full line. net/http also does one-byte background
	// reads to detect disconnects and starts its header timer after Peek(4).
	if _, err := c.reader.Peek(1); err != nil {
		return 0, err
	}
	b, _ := c.reader.Peek(min(len(p), c.reader.Buffered()))
	end := bytes.IndexByte(b, '\n')
	if end >= 0 {
		b = b[:end+1]
	}
	// Match the server header budget including net/http’s 4 KiB read-ahead.
	if len(c.line)+len(b) > maxProxyHeaderBytes+4096 {
		c.rejected = errFraming
		return 0, c.rejected
	}
	if end < 0 {
		c.line = append(c.line, b...)
	} else {
		line := b[:end]
		if len(c.line) > 0 {
			line = append(c.line, line...)
			c.line = nil
		}
		if !c.advance(bytes.TrimSuffix(line, []byte("\r"))) {
			// Withhold the terminating newline. net/http handles the parse
			// error in response order, writing 400 and closing the connection.
			c.rejected = errFraming
			return 0, c.rejected
		}
	}
	n := copy(p, b)
	c.reader.Discard(n)
	return n, nil
}

func (c *framingConn) advance(line []byte) bool {
	switch c.phase {
	case requestLine:
		line = bytes.TrimLeft(line, "\r\n")
		if len(line) == 0 {
			return true
		}
		if bytes.Equal(line, []byte("PRI * HTTP/2.0")) {
			c.stopFraming()
			return true
		}
		c.legacy = bytes.HasSuffix(line, []byte(" HTTP/1.0"))
		c.phase = headerLine
	case headerLine:
		if len(line) == 0 {
			c.phase = requestLine
			if c.hasTE && !c.legacy {
				c.phase = chunkLine
			} else {
				c.remaining = c.length
			}
			c.hasCL, c.hasTE, c.continuedCL, c.length = false, false, false, 0
			return true
		}
		if line[0] == ' ' || line[0] == '\t' {
			if !c.continuedCL {
				return true
			}
		} else {
			name, value, _ := bytes.Cut(line, []byte(":"))
			c.continuedCL = bytes.EqualFold(name, []byte("Content-Length"))
			c.hasCL = c.hasCL || c.continuedCL
			c.hasTE = c.hasTE || bytes.EqualFold(name, []byte("Transfer-Encoding"))
			if c.hasCL && c.hasTE {
				return false
			}
			if !c.continuedCL {
				return true
			}
			line = value
		}
		if value := bytes.Trim(line, " \t"); len(value) > 0 {
			n, err := strconv.ParseUint(string(value), 10, 63)
			if err != nil {
				return false
			}
			c.length = n
		}
	case chunkLine:
		size, _, _ := bytes.Cut(line, []byte(";"))
		n, err := strconv.ParseUint(string(bytes.TrimRight(size, " \t")), 16, 64)
		if err != nil || n > ^uint64(0)-2 {
			return false
		}
		if n == 0 {
			c.phase = trailers
		} else {
			c.remaining = n + 2 // include chunk CRLF
		}
	case trailers:
		if len(line) == 0 {
			c.phase = requestLine
		}
	}
	return true
}
