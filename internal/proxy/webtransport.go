package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"mogate/internal/model"
)

// Keep the common transport and pooled connections for unmodified sites.
// Only options which change dialing/TLS require dedicated transports.
func (r *route) configureTransports(m *Manager, rpc *http.Transport, echo bool) {
	type key struct{ connect, read int }
	transports := map[key]http.RoundTripper{}
	configure := func(p *compiledPolicy) {
		opt := p.Proxy
		k := key{opt.ConnectTimeoutSec, opt.ReadTimeoutSec}
		if tr := transports[k]; tr != nil {
			p.transport = tr
			return
		}
		var tr http.RoundTripper = r.proxy.Transport
		if k != (key{}) || r.originTLS != nil {
			custom := func(base *http.Transport) *http.Transport {
				t := base.Clone()
				if r.originTLS != nil {
					t.TLSClientConfig = r.originTLS.Clone()
				}
				if k.connect > 0 {
					d := time.Duration(k.connect) * time.Second
					t.DialContext = (&net.Dialer{Timeout: d, KeepAlive: 30 * time.Second}).DialContext
					t.TLSHandshakeTimeout = d
				}
				if k.read > 0 {
					t.ResponseHeaderTimeout = time.Duration(k.read) * time.Second
				}
				r.customTransports = append(r.customTransports, t)
				return t
			}
			tr = custom(m.transport)
			if r.site.HTTP2Enabled() && rpc != nil {
				tr = grpcTransport{tr, custom(rpc)}
			}
			if echo {
				tr = echoTransport{m.echo, tr}
			}
		}
		p.transport = tr
		transports[k] = tr
	}
	configure(r.policy)
	for _, t := range r.paths {
		configure(t.policy)
		if t.Policy != nil && t.Policy.Cache == nil {
			t.policy.cache = r.policy.cache
		}
	}
	r.proxy.Transport = gatewayTransport{r}
	r.proxy.ErrorHandler = func(w http.ResponseWriter, req *http.Request, err error) {
		// The outbound request here still carries the downstream context.
		// There is no client to send an error page to. The outer handler
		// records 499 only if it has not already committed a response.
		if req.Context().Err() == context.Canceled {
			return
		}
		code := 502
		var timeout net.Error
		switch {
		case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout():
			code = 504
		case errors.Is(err, errRequestHeaders):
			code = 400
		case errors.Is(err, errScriptUnavailable):
			code = 404
		}
		http.Error(w, http.StatusText(code), code)
	}
}

func (t routingTable) closeIdle() {
	for _, v := range t {
		for _, r := range v.byName {
			for _, tr := range r.customTransports {
				tr.CloseIdleConnections()
			}
		}
	}
}

type gatewayTransport struct{ r *route }

var errRequestHeaders = errors.New("invalid expanded request headers")

func canRetry(req *http.Request) bool {
	return (req.Method == "GET" || req.Method == "HEAD" || req.Method == "OPTIONS") &&
		req.Body == nil && req.Header.Get("Upgrade") == "" && req.ContentLength == 0
}

func retryable(resp *http.Response, err error) bool {
	return err != nil || resp.StatusCode == 502 || resp.StatusCode == 503 || resp.StatusCode == 504
}

func (g gatewayTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	s := req.Context().Value(requestKey{}).(*requestState)
	p := s.policy
	if s.location != nil && s.location.App != nil {
		if err := s.applyRequestHeaders(req); err != nil {
			if req.Body != nil {
				_ = req.Body.Close()
			}
			return nil, errRequestHeaders
		}
		resp, err := g.r.callApp(req, s)
		if err == nil {
			resp, err = bufferResponse(resp, p.Proxy)
		}
		return resp, err
	}
	baseHeaders := req.Header.Clone()
	if err := s.applyRequestHeaders(req); err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, errRequestHeaders
	}
	var lookup cacheLookup
	key := cacheKey(req, s, g.r.site)
	if key != "" {
		lookup = p.cache.lookup(req.Context(), key)
		defer lookup.release()
		if err := req.Context().Err(); err != nil {
			return nil, err
		}
		if hit := lookup.fresh; hit != nil {
			s.cache = "HIT"
			return hit.response(req), nil
		}
		s.cache = "MISS"
	} else if p.cache != nil {
		s.cache = "BYPASS"
	}
	attempts := 1
	if s.retryURL != nil && !s.node.echo {
		attempts += p.Proxy.RetryCount()
	}
	var tried map[*url.URL]bool
	if attempts > 1 {
		tried = map[*url.URL]bool{s.node.target: true}
	}
	var resp *http.Response
	var err error
	for i := 0; i < attempts; i++ {
		s.attempts++
		s.upstream = req.URL.Host
		start := time.Now()
		resp, err = roundTripOnce(req, p)
		// Sum attempts through their headers (or failure), excluding local
		// buffering, downstream writes and the lifetime of streaming bodies.
		s.upstreamTime += time.Since(start)
		if err == nil {
			resp, err = bufferResponse(resp, p.Proxy)
		}
		if !retryable(resp, err) || i+1 >= attempts || req.Context().Err() != nil {
			break
		}
		next, ok := s.pool.alternate(tried)
		if !ok || next.echo {
			break
		}
		tried[next.target] = true
		if resp != nil {
			resp.Body.Close()
		}
		s.useNode(s.pool, next)
		out := req.Clone(req.Context())
		out.Header = baseHeaders.Clone()
		in := s.request.WithContext(req.Context())
		in.URL = s.retryURL
		out.URL = new(*s.retryURL)
		out.Host = ""
		setTarget(&httputil.ProxyRequest{In: in, Out: out}, s, next)
		if err := s.applyRequestHeaders(out); err != nil {
			return nil, errRequestHeaders
		}
		req = out
	}
	if stale := lookup.stale; stale != nil && req.Context().Err() == nil {
		if p.cache.staleResponse(stale, retryable(resp, err), lookup.gen) {
			if resp != nil {
				resp.Body.Close()
			}
			s.cache = "STALE"
			return stale.response(req), nil
		}
	}
	if err != nil {
		return nil, err
	}
	if key != "" {
		p.cache.capture(resp, key, &lookup)
	}
	return resp, nil
}

// A read timeout bounds a blocked Read, not the lifetime of an SSE session.
// Do not wrap a 101 body: ReverseProxy needs its bidirectional ReadWriteCloser.
type timedBody struct {
	io.ReadCloser
	idle   time.Duration
	cancel context.CancelFunc
}

func (b *timedBody) Read(p []byte) (int, error) {
	if b.idle == 0 {
		return b.ReadCloser.Read(p)
	}
	timer := time.AfterFunc(b.idle, b.cancel)
	n, err := b.ReadCloser.Read(p)
	if !timer.Stop() && err != io.EOF {
		return n, context.DeadlineExceeded
	}
	return n, err
}
func (b *timedBody) Close() error { b.cancel(); return b.ReadCloser.Close() }

func roundTripOnce(req *http.Request, p *compiledPolicy) (*http.Response, error) {
	opt := p.Proxy
	var cancel context.CancelFunc
	var timer *time.Timer
	if (opt.SendTimeoutSec > 0 || opt.ReadTimeoutSec > 0) && req.Header.Get("Upgrade") == "" {
		ctx, stop := context.WithCancelCause(req.Context())
		cancel = func() { stop(nil) }
		if opt.SendTimeoutSec > 0 {
			timer = time.AfterFunc(time.Duration(opt.SendTimeoutSec)*time.Second, func() { stop(context.DeadlineExceeded) })
			ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteRequest: func(httptrace.WroteRequestInfo) { timer.Stop() }})
		}
		req = req.WithContext(ctx)
	}
	resp, err := p.transport.RoundTrip(req)
	if timer != nil {
		timer.Stop()
	}
	if err != nil {
		if cancel != nil {
			if errors.Is(context.Cause(req.Context()), context.DeadlineExceeded) {
				err = context.DeadlineExceeded
			}
			cancel()
		}
		return nil, err
	}
	if cancel != nil {
		resp.Body = &timedBody{resp.Body, time.Duration(opt.ReadTimeoutSec) * time.Second, cancel}
	}
	return resp, nil
}

func bufferResponse(resp *http.Response, opt model.ProxyOptions) (*http.Response, error) {
	if shouldBuffer(resp, opt) {
		size := opt.BufferKB
		if size == 0 {
			size = 64
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, int64(size)<<10))
		if err != nil {
			resp.Body.Close()
			return nil, err
		}
		resp.Body = replay{io.MultiReader(bytes.NewReader(data), resp.Body), resp.Body}
	}
	return resp, nil
}

func shouldBuffer(resp *http.Response, opt model.ProxyOptions) bool {
	if opt.Buffering != "on" || resp.StatusCode == 101 || resp.Header.Get("X-Accel-Buffering") == "no" {
		return false
	}
	t := strings.ToLower(resp.Header.Get("Content-Type"))
	return !strings.HasPrefix(t, "text/event-stream") && !strings.HasPrefix(t, "application/grpc")
}
