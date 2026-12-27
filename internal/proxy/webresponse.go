package proxy

import (
	"compress/gzip"
	"context"
	"html"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/andybalholm/brotli"
	"mogate/internal/model"
)

// Shared by HTTP/2 and HTTP/3 streams of one connection. Each response may
// have a different rate. Charge only bytes actually sent on the wire.
type paceKey struct{}
type pacer struct {
	mu   sync.Mutex
	next time.Time
}

func pacedContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, paceKey{}, &pacer{})
}

func (p *pacer) wait(ctx context.Context, n, rateKB int) error {
	if rateKB <= 0 || n <= 0 {
		return nil
	}
	p.mu.Lock()
	now := time.Now()
	if p.next.Before(now) {
		p.next = now
	}
	p.next = p.next.Add(time.Duration(n) * time.Second / time.Duration(int64(rateKB)*1024))
	delay := p.next.Sub(now)
	p.mu.Unlock()
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type pacedWriter struct {
	dst  io.Writer
	ctx  context.Context
	pace *pacer
	rate int
	free int64
}

func (w *pacedWriter) Write(data []byte) (int, error) {
	n := 0
	for len(data) > 0 {
		size := min(len(data), max(1024, min(32<<10, w.rate*64)))
		free := min(int64(size), w.free)
		w.free -= free
		if err := w.pace.wait(w.ctx, size-int(free), w.rate); err != nil {
			return n, err
		}
		m, err := w.dst.Write(data[:size])
		n += m
		if err != nil {
			return n, err
		}
		if m < size {
			return n, io.ErrShortWrite
		}
		data = data[m:]
	}
	return n, nil
}

type compressor interface {
	io.WriteCloser
	Flush() error
}

// This writer wraps only content responses. It must not replace WAF denials,
// challenge responses, login forms, maintenance pages or protocol upgrades.
type contentWriter struct {
	http.ResponseWriter
	route           *route
	state           *requestState
	out             io.Writer
	encoder         compressor
	wrote, replaced bool
}

func (w *contentWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *contentWriter) WriteHeader(code int) {
	if code < 200 {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	if w.wrote {
		return
	}
	w.wrote = true
	h, s := w.Header(), w.state
	w.out = w.ResponseWriter
	if !s.blocked {
		target, status := w.route.fixedError(s, code)
		headers := s.policy.ResponseHeaders
		if target != nil {
			headers = target.policy.ResponseHeaders
		}
		if err := s.headers(h, nil, headers); err != nil {
			clear(h)
			w.replaced = true
			w.ResponseWriter.WriteHeader(400)
			return
		}
		if s.policy.CORS != nil && !s.preflight {
			s.corsHeaders(h)
		}
		if s.sticky != nil {
			http.SetCookie(w.ResponseWriter, s.sticky)
		}
		if s.cache != "" {
			h.Set("X-MoGate-Cache", s.cache)
		}
		if target != nil {
			body, typ := target.StatusBody, target.StatusContentType
			if typ == "" {
				body, typ = http.StatusText(status)+"\n", "text/plain; charset=utf-8"
			}
			w.writeError(status, typ, body)
			return
		}
		if code >= 400 && len(s.policy.ErrorPages) > 0 && (!s.originResponse || s.policy.InterceptErrors != "off") {
			if body := w.route.errorDocument(s, code); body != "" {
				h.Set("Cache-Control", "no-store")
				w.writeError(code, "text/html; charset=utf-8", body)
				return
			}
		}
		if opts := s.policy.Proxy; opts.LimitRateKB > 0 {
			ctx := s.request.Context()
			p, _ := ctx.Value(paceKey{}).(*pacer)
			if p == nil {
				p = &pacer{}
			}
			w.out = &pacedWriter{w.out, ctx, p, opts.LimitRateKB, int64(opts.LimitAfterKB) << 10}
		}
		if code == 200 && s.policy.Compression != nil {
			w.compress(s.policy.Compression)
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

// Only status handlers can be selected here. Resolve once and stop, even
// when the handler's status is also listed in an inherited error_page.
func (r *route) fixedError(s *requestState, code int) (*pathTarget, int) {
	if s.fixedResponse != nil {
		return s.fixedResponse, code
	}
	if code < 400 || s.policy == nil || s.originResponse && s.policy.InterceptErrors == "off" {
		return nil, 0
	}
	for _, page := range s.policy.ErrorPages {
		if page.Code != code {
			continue
		}
		t := r.named[page.Named]
		if t == nil {
			return nil, 0
		}
		if page.Status != 0 {
			return t, page.Status
		}
		return t, t.Status
	}
	return nil, 0
}

func (w *contentWriter) writeError(code int, typ, body string) {
	h := w.Header()
	for _, name := range []string{"Content-Encoding", "Content-Range", "ETag", "Last-Modified", "Accept-Ranges", "Content-Disposition", "Trailer", "Location"} {
		h.Del(name)
	}
	h.Set("Content-Type", typ)
	if h.Get("Cache-Control") == "" {
		h.Set("Cache-Control", "no-store")
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; sandbox")
	w.replaced = true
	w.ResponseWriter.WriteHeader(code)
	if w.state.request.Method != "HEAD" {
		_, _ = io.WriteString(w.ResponseWriter, body)
	}
}

func (w *contentWriter) Write(p []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(200)
	}
	if w.replaced {
		return len(p), nil
	}
	return w.out.Write(p)
}

func (w *contentWriter) FlushError() error {
	if !w.wrote {
		w.WriteHeader(200)
	}
	if w.encoder != nil {
		if err := w.encoder.Flush(); err != nil {
			return err
		}
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *contentWriter) close() {
	if w.encoder != nil {
		_ = w.encoder.Close()
	}
}

func (r *route) errorDocument(s *requestState, code int) string {
	for _, page := range s.policy.ErrorPages {
		if page.Code != code {
			continue
		}
		body := page.HTML
		if page.File != "" {
			root, err := staticRoot(page.Root, r.dataDir)
			if err != nil {
				return ""
			}
			defer root.Close()
			file, info, err := openAsset(root, strings.TrimPrefix(page.File, "/"))
			if err != nil || file == nil {
				return ""
			}
			defer file.Close()
			if info.Size() > 128<<10 {
				return ""
			}
			b, err := io.ReadAll(io.LimitReader(file, 128<<10))
			if err != nil {
				return ""
			}
			body = string(b)
		}
		return strings.NewReplacer("{{status}}", strconv.Itoa(code), "{{message}}", http.StatusText(code),
			"{{request_id}}", s.vars.value("request_id"), "{{uri}}", html.EscapeString(s.request.URL.Path)).Replace(body)
	}
	return ""
}

func (w *contentWriter) compress(c *model.Compression) {
	h, req := w.Header(), w.state.request
	if !c.Gzip && !c.Brotli || req.Method == "HEAD" || req.Header.Get("Range") != "" ||
		h.Get("Content-Encoding") != "" || h.Get("Content-Range") != "" ||
		strings.Contains(strings.ToLower(h.Get("Cache-Control")), "no-transform") {
		return
	}
	typ, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil || typ == "text/event-stream" || strings.HasPrefix(typ, "application/grpc") {
		return
	}
	types := c.Types
	if len(types) == 0 {
		types = []string{"text/*", "application/javascript", "application/json", "application/xml", "image/svg+xml", "application/wasm"}
	}
	ok := false
	for _, item := range types {
		if strings.EqualFold(item, typ) || strings.HasSuffix(item, "/*") && strings.HasPrefix(typ, strings.TrimSuffix(strings.ToLower(item), "*")) {
			ok = true
			break
		}
	}
	if !ok {
		return
	}
	if n, err := strconv.Atoi(h.Get("Content-Length")); err == nil && n < c.MinBytes {
		return
	}
	if !httpgutsVary(h, "Accept-Encoding") {
		h.Add("Vary", "Accept-Encoding")
	}
	var options []string
	if c.Gzip {
		options = append(options, "gzip")
	}
	if c.Brotli {
		options = append(options, "br")
	}
	encoding := preferredEncoding(req.Header, options...)
	level := c.Level
	if level == 0 {
		level = 4
	}
	switch encoding {
	case "gzip":
		w.encoder, _ = gzip.NewWriterLevel(w.out, level)
	case "br":
		w.encoder = brotli.NewWriterLevel(w.out, level)
	default:
		return
	}
	w.out = w.encoder
	h.Set("Content-Encoding", encoding)
	h.Del("Content-Length")
	h.Del("Accept-Ranges")
	h.Del("Content-MD5")
	if etag := h.Get("ETag"); strings.HasPrefix(etag, `"`) {
		h.Set("ETag", "W/"+etag)
	}
}

func httpgutsVary(h http.Header, field string) bool {
	for _, line := range h.Values("Vary") {
		for name := range strings.SplitSeq(line, ",") {
			if strings.EqualFold(strings.TrimSpace(name), field) {
				return true
			}
		}
	}
	return false
}
