package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http/httpguts"
	"mogate/internal/model"
)

var errScriptUnavailable = errors.New("script unavailable")
var appParamName = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

func validEndpoint(address string) bool {
	host, port, err := net.SplitHostPort(address)
	n, e := strconv.Atoi(port)
	return err == nil && e == nil && n > 0 && n <= 65535 && host != "" && !strings.ContainsAny(host, " /\\\r\n\t\x00$@?#*")
}

func validateApp(a *model.AppGateway, names map[string]bool) error {
	if socket, ok := strings.CutPrefix(a.Address, "unix:"); ok {
		if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket || strings.ContainsAny(socket, "\x00\n\r$") {
			return errors.New("无效的 Unix 套接字路径")
		}
	} else if !validEndpoint(a.Address) {
		return errors.New("应用地址应为主机:端口或 unix:/绝对路径")
	}
	switch a.Protocol {
	case "fastcgi":
		if !model.ValidDocumentRoot(a.Root) {
			return errors.New("FastCGI 需要非根目录的脚本绝对目录")
		}
		if a.Script != "" && (!validRoutePath("/"+a.Script) || strings.Contains("/"+a.Script, "/.") || !strings.HasSuffix(a.Script, ".php")) {
			return errors.New("固定 PHP 入口必须是目录内的相对 .php 文件")
		}
	case "scgi", "uwsgi":
		if a.Script != "" || a.Root != "" && !model.ValidDocumentRoot(a.Root) {
			return errors.New("无效的应用目录或脚本")
		}
	default:
		return errors.New("应用协议需要 fastcgi、uwsgi 或 scgi")
	}
	if len(a.Params) > 64 {
		return errors.New("应用参数最多 64 项")
	}
	for _, param := range a.Params {
		if !appParamName.MatchString(param.Name) {
			return fmt.Errorf("无效的应用参数 %q", param.Name)
		}
		switch param.Name {
		case "PHP_VALUE", "PHP_ADMIN_VALUE", "SCRIPT_FILENAME", "SCRIPT_NAME", "DOCUMENT_ROOT", "HTTP_PROXY", "CONTENT_LENGTH", "SCGI", "REQUEST_URI", "REQUEST_METHOD", "QUERY_STRING", "REDIRECT_STATUS":
			return fmt.Errorf("不可覆盖受保护的应用参数 %s", param.Name)
		}
		if err := checkTemplate(param.Value, names, 0); err != nil {
			return err
		}
	}
	return nil
}

func (r *route) appParams(req *http.Request, s *requestState) (map[string]string, error) {
	a := s.location.App
	length := req.ContentLength
	if length < 0 {
		return nil, errors.New("unknown request length")
	}
	_, port, _ := net.SplitHostPort(s.request.RemoteAddr)
	env := map[string]string{
		"GATEWAY_INTERFACE": "CGI/1.1", "SERVER_SOFTWARE": "MoGate", "SERVER_PROTOCOL": s.request.Proto,
		"REQUEST_METHOD": req.Method, "REQUEST_URI": s.request.URL.RequestURI(), "DOCUMENT_URI": req.URL.Path,
		"QUERY_STRING": req.URL.RawQuery, "REQUEST_SCHEME": s.vars.value("scheme"),
		"CONTENT_LENGTH": strconv.FormatInt(length, 10), "CONTENT_TYPE": req.Header.Get("Content-Type"),
		"REMOTE_ADDR": s.ip, "REMOTE_PORT": port, "SERVER_NAME": hostName(s.request.Host), "SERVER_PORT": strconv.Itoa(r.site.ListenPort),
		"HTTP_HOST": req.Host, "DOCUMENT_ROOT": a.Root, "SCRIPT_NAME": "", "PATH_INFO": req.URL.Path,
	}
	if s.request.TLS != nil {
		env["HTTPS"] = "on"
	}
	if a.Protocol == "fastcgi" {
		name := a.Script
		if name == "" {
			name = strings.TrimPrefix(req.URL.Path, "/")
		}
		if !strings.HasSuffix(name, ".php") || !validRoutePath("/"+name) {
			return nil, errScriptUnavailable
		}
		root, err := staticRoot(a.Root, r.dataDir)
		if err != nil {
			return nil, errScriptUnavailable
		}
		defer root.Close()
		info, err := staticInfo(root, name)
		if err != nil || !info.Mode().IsRegular() {
			return nil, errScriptUnavailable
		}
		env["SCRIPT_FILENAME"] = filepath.Join(root.Name(), name)
		env["SCRIPT_NAME"] = "/" + name
		env["REDIRECT_STATUS"] = "200"
		delete(env, "PATH_INFO")
	}
	for k, values := range req.Header {
		switch strings.ToLower(k) {
		case "proxy", "connection", "content-type", "content-length", "transfer-encoding", "upgrade", "host", "trailer":
			continue
		}
		if len(values) == 0 || strings.Contains(k, "_") {
			continue
		}
		name := "HTTP_" + strings.ReplaceAll(strings.ToUpper(k), "-", "_")
		sep := ", "
		if strings.EqualFold(k, "cookie") {
			sep = "; "
		}
		env[name] = strings.Join(values, sep)
	}
	for _, p := range a.Params {
		value, err := s.vars.expand(p.Value)
		if err != nil {
			return nil, err
		}
		env[p.Name] = value
	}
	return env, nil
}

func timeoutSeconds(n, defaultSeconds int) time.Duration {
	if n == 0 {
		n = defaultSeconds
	}
	return time.Duration(n) * time.Second
}

// Each request owns one connection. No multiplexing, shell execution or local
// interpreter is involved. Cancellation closes both request and response I/O.
func (r *route) callApp(req *http.Request, s *requestState) (*http.Response, error) {
	if req.Body != nil {
		defer req.Body.Close()
	}
	env, err := r.appParams(req, s)
	if err != nil {
		return nil, err
	}
	a := s.location.App
	network, address := "tcp", a.Address
	if socket, ok := strings.CutPrefix(address, "unix:"); ok {
		network, address = "unix", socket
	}
	opts := s.policy.Proxy
	start := time.Now()
	s.upstream, s.attempts = a.Address, 1
	defer func() { s.upstreamTime = time.Since(start) }()
	dialer := net.Dialer{Timeout: timeoutSeconds(opts.ConnectTimeoutSec, 5)}
	conn, err := dialer.DialContext(req.Context(), network, address)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(req.Context(), func() { conn.Close() })
	done := func() { stop(); conn.Close() }
	owned := true
	defer func() {
		if owned {
			done()
		}
	}()
	conn.SetWriteDeadline(time.Now().Add(timeoutSeconds(opts.SendTimeoutSec, 60)))
	writer := bufio.NewWriter(conn)
	if err := writeApp(writer, a.Protocol, env, req.Body); err != nil {
		return nil, err
	}
	if err := writer.Flush(); err != nil {
		return nil, err
	}
	var src io.Reader = &appReader{conn, timeoutSeconds(opts.ReadTimeoutSec, 60)}
	if a.Protocol == "fastcgi" {
		src = &fcgiOutput{src: src}
	}
	resp, err := readAppResponse(src, req)
	if err != nil {
		return nil, err
	}
	owned = false
	resp.Body = &appBody{resp.Body, done}
	return resp, nil
}

type appReader struct {
	net.Conn
	idle time.Duration
}

func (r *appReader) Read(p []byte) (int, error) {
	r.Conn.SetReadDeadline(time.Now().Add(r.idle))
	return r.Conn.Read(p)
}

type appBody struct {
	io.ReadCloser
	done func()
}

func (b *appBody) Close() error { b.done(); return b.ReadCloser.Close() }

func paramLength(dst []byte, size int) []byte {
	if size < 128 {
		return append(dst, byte(size))
	}
	return binary.BigEndian.AppendUint32(dst, uint32(size)|0x80000000)
}

func writeApp(w io.Writer, protocol string, env map[string]string, body io.Reader) error {
	var data []byte
	if protocol == "scgi" {
		data = fmt.Appendf(data, "CONTENT_LENGTH\x00%s\x00SCGI\x001\x00", env["CONTENT_LENGTH"])
	}
	for k, v := range env {
		if strings.ContainsRune(v, 0) || len(k)+len(v) > 65535 {
			return errors.New("invalid CGI parameter")
		}
		switch protocol {
		case "fastcgi":
			data = paramLength(data, len(k))
			data = paramLength(data, len(v))
			data = append(data, k...)
			data = append(data, v...)
		case "uwsgi":
			data = binary.LittleEndian.AppendUint16(data, uint16(len(k)))
			data = append(data, k...)
			data = binary.LittleEndian.AppendUint16(data, uint16(len(v)))
			data = append(data, v...)
		case "scgi":
			if k == "CONTENT_LENGTH" {
				continue
			}
			data = append(append(data, k...), 0)
			data = append(append(data, v...), 0)
		}
		if len(data) > 256<<10 {
			return errors.New("CGI parameters too large")
		}
	}
	switch protocol {
	case "fastcgi":
		if err := writeFCGI(w, 1, []byte{0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
			return err
		}
		for len(data) > 0 {
			n := min(len(data), 65535)
			if err := writeFCGI(w, 4, data[:n]); err != nil {
				return err
			}
			data = data[n:]
		}
		if err := writeFCGI(w, 4, nil); err != nil {
			return err
		}
		if body != nil {
			buf := make([]byte, 32<<10)
			for {
				n, err := body.Read(buf)
				if n != 0 {
					if e := writeFCGI(w, 5, buf[:n]); e != nil {
						return e
					}
				}
				if err == io.EOF {
					break
				}
				if err != nil {
					return err
				}
			}
		}
		return writeFCGI(w, 5, nil)
	case "uwsgi":
		if len(data) > 65535 {
			return errors.New("uWSGI parameters too large")
		}
		if _, err := w.Write([]byte{0, byte(len(data)), byte(len(data) >> 8), 0}); err != nil {
			return err
		}
	case "scgi":
		if _, err := fmt.Fprintf(w, "%d:", len(data)); err != nil {
			return err
		}
		data = append(data, ',')
	}
	if _, err := w.Write(data); err != nil {
		return err
	}
	if body != nil {
		_, err := io.Copy(w, body)
		return err
	}
	return nil
}

func writeFCGI(w io.Writer, kind byte, body []byte) error {
	h := [8]byte{1, kind, 0, 1, byte(len(body) >> 8), byte(len(body)), 0, 0}
	if _, err := w.Write(h[:]); err != nil {
		return err
	}
	if len(body) > 0 {
		_, err := w.Write(body)
		return err
	}
	return nil
}

type fcgiOutput struct {
	src                io.Reader
	remaining, padding int
	done               bool
}

func (f *fcgiOutput) Read(p []byte) (int, error) {
	if f.done {
		return 0, io.EOF
	}
	for f.remaining == 0 {
		if f.padding > 0 {
			if _, err := io.CopyN(io.Discard, f.src, int64(f.padding)); err != nil {
				return 0, io.ErrUnexpectedEOF
			}
		}
		var h [8]byte
		if _, err := io.ReadFull(f.src, h[:]); err != nil {
			return 0, io.ErrUnexpectedEOF
		}
		if h[0] != 1 || binary.BigEndian.Uint16(h[2:]) != 1 {
			return 0, errors.New("invalid FastCGI record")
		}
		n := int(binary.BigEndian.Uint16(h[4:]))
		f.padding = int(h[6])
		switch h[1] {
		case 6:
			f.remaining = n
		case 7:
			f.padding += n // Do not relay STDERR to the visitor.
		case 3:
			var end [8]byte
			if n != 8 {
				return 0, errors.New("invalid FastCGI end record")
			}
			if _, err := io.ReadFull(f.src, end[:]); err != nil || end[4] != 0 {
				return 0, errors.New("FastCGI request failed")
			}
			f.done = true
			return 0, io.EOF
		default:
			return 0, errors.New("unexpected FastCGI message")
		}
	}
	n, err := f.src.Read(p[:min(f.remaining, len(p))])
	f.remaining -= n
	if err == io.EOF && f.remaining > 0 {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

// Accept either CGI Status headers or a uWSGI HTTP/1.x status line. Separate
// bounded header parsing from the streamed response body.
func readAppResponse(src io.Reader, req *http.Request) (*http.Response, error) {
	limit := &io.LimitedReader{R: src, N: 64 << 10}
	br := bufio.NewReader(limit)
	var resp *http.Response
	if prefix, _ := br.Peek(5); bytes.Equal(prefix, []byte("HTTP/")) {
		var err error
		resp, err = http.ReadResponse(br, req)
		if err != nil {
			return nil, err
		}
	} else {
		mime, err := textproto.NewReader(br).ReadMIMEHeader()
		if err != nil {
			return nil, err
		}
		h := http.Header(mime)
		code := 200
		if status := h.Get("Status"); status != "" {
			status, _, _ = strings.Cut(status, " ")
			code, err = strconv.Atoi(status)
			if err != nil {
				return nil, err
			}
			h.Del("Status")
		} else if h.Get("Location") != "" {
			code = 302
		}
		if h.Get("Transfer-Encoding") != "" || len(h.Values("Content-Length")) > 1 {
			return nil, errors.New("invalid CGI response framing")
		}
		length := int64(-1)
		var body io.Reader = br
		if v := h.Get("Content-Length"); v != "" {
			length, err = strconv.ParseInt(v, 10, 64)
			if err != nil || length < 0 {
				return nil, errors.New("invalid CGI response length")
			}
			body = io.LimitReader(br, length)
		}
		if req.Method == "HEAD" || code == 204 || code == 304 {
			body = http.NoBody
		}
		resp = &http.Response{StatusCode: code, Status: fmt.Sprintf("%d %s", code, http.StatusText(code)), Header: h, Request: req,
			Body: io.NopCloser(body), ContentLength: length, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 599 {
		return nil, errors.New("invalid application status")
	}
	for k, values := range resp.Header {
		if !httpguts.ValidHeaderFieldName(k) {
			return nil, errors.New("invalid application header")
		}
		for _, v := range values {
			if !httpguts.ValidHeaderFieldValue(v) {
				return nil, errors.New("invalid application header value")
			}
		}
	}
	limit.N = 1 << 62
	return resp, nil
}
