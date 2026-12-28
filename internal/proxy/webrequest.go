package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http/httpguts"
	"mogate/internal/engine/waitingroom"
	"mogate/internal/model"
)

// Modules are trusted Go code linked into the binary. Returning false means
// the module completed the response. No scripts or libraries are loaded from
// an administrator-supplied path.
type HTTPModule func(http.ResponseWriter, *http.Request) bool

var moduleRegistry = struct {
	sync.RWMutex
	items map[string]HTTPModule
}{items: map[string]HTTPModule{
	"request_id": func(w http.ResponseWriter, r *http.Request) bool {
		s := r.Context().Value(requestKey{}).(*requestState)
		id := s.vars.value("request_id")
		r.Header.Set("X-Request-ID", id)
		w.Header().Set("X-Request-ID", id)
		return true
	},
	"deny_trace": func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodTrace {
			http.Error(w, "Method not allowed", 405)
			return false
		}
		return true
	},
}}

func RegisterHTTPModule(name string, fn HTTPModule) error {
	moduleRegistry.Lock()
	defer moduleRegistry.Unlock()
	if !mapNamePattern.MatchString(name) || fn == nil || moduleRegistry.items[name] != nil {
		return fmt.Errorf("无效或重复的 HTTP 模块 %q", name)
	}
	moduleRegistry.items[name] = fn
	return nil
}

func HTTPModules() []string {
	moduleRegistry.RLock()
	defer moduleRegistry.RUnlock()
	items := make([]string, 0, len(moduleRegistry.items))
	for k := range moduleRegistry.items {
		items = append(items, k)
	}
	slices.Sort(items)
	return items
}

func compileModules(names []string) ([]HTTPModule, error) {
	moduleRegistry.RLock()
	defer moduleRegistry.RUnlock()
	var out []HTTPModule
	for i, k := range names {
		fn := moduleRegistry.items[k]
		if fn == nil || slices.Contains(names[:i], k) {
			return nil, fmt.Errorf("未知或重复的 HTTP 模块 %q", k)
		}
		out = append(out, fn)
	}
	return out, nil
}

func (s *requestState) headers(h http.Header, req *http.Request, rules []model.HeaderRule) error {
	for _, rule := range rules {
		if rule.Op == "remove" {
			h.Del(rule.Name)
			if req != nil {
				req.Trailer.Del(rule.Name)
				// Without an explicit empty entry Go adds its own User-Agent.
				if strings.EqualFold(rule.Name, "User-Agent") {
					h["User-Agent"] = nil
				}
			}
			continue
		}
		value, err := s.vars.expand(rule.Value)
		if err != nil || !httpguts.ValidHeaderFieldValue(value) {
			return errors.New("invalid expanded header")
		}
		if req != nil && strings.EqualFold(rule.Name, "host") {
			if value == "" || !httpguts.ValidHostHeader(value) {
				return errors.New("invalid host")
			}
			req.Host = value
			continue
		}
		switch rule.Op {
		case "add":
			h.Add(rule.Name, value)
		default:
			h.Set(rule.Name, value)
		}
	}
	return nil
}

func (s *requestState) applyRequestHeaders(req *http.Request) error {
	s.vars.proxyHost = req.URL.Host
	if s.panel {
		req.Header.Del("X-Real-Port")
	}
	if err := s.headers(req.Header, req, s.policy.RequestHeaders); err != nil {
		return err
	}
	if s.panel {
		// Read only configured rules. Never infer TLS from a client-supplied
		// X-Forwarded-Ssl, or forward a client-supplied source port.
		req.Header.Set("X-Forwarded-Host", s.vars.value("host"))
		req.Header.Set("X-Forwarded-For", s.proxyChain)

		for _, rule := range s.policy.RequestHeaders {
			if rule.Op != "" && rule.Op != "set" {
				continue
			}
			if strings.EqualFold(rule.Name, "REMOTE-HOST") && rule.Value == "$remote_addr" && req.Header.Get("X-Real-Port") == "" {
				if port := s.vars.value("remote_port"); port != "" {
					req.Header.Set("X-Real-Port", port)
				}
			}
			if strings.EqualFold(rule.Name, "X-Forwarded-Ssl") && rule.Value == "on" {
				req.Header.Set("X-Forwarded-Proto", "https")
			}
		}
	}
	// Never trust a caller's own identity headers if an auth service was
	// expected to supply them, even when it didn't return a value.
	if a := s.policy.Auth; a != nil {
		for _, name := range a.CopyHeaders {
			req.Header.Del(name)
			for _, value := range s.authHeaders.Values(name) {
				req.Header.Add(name, value)
			}
		}
	}
	return nil
}

func (s *requestState) corsHeaders(h http.Header) bool {
	c := s.policy.CORS
	if c == nil {
		return false
	}
	for _, key := range []string{"Allow-Origin", "Allow-Headers", "Allow-Methods", "Allow-Credentials", "Expose-Headers", "Max-Age"} {
		h.Del("Access-Control-" + key)
	}
	h.Add("Vary", "Origin")
	origin := s.request.Header.Get("Origin")
	if origin == "" || len(s.request.Header.Values("Origin")) != 1 {
		return false
	}
	if slices.Contains(c.Origins, "*") {
		origin = "*"
	} else if !slices.Contains(c.Origins, origin) {
		return false
	}
	h.Set("Access-Control-Allow-Origin", origin)
	if c.Credentials {
		h.Set("Access-Control-Allow-Credentials", "true")
	}
	if len(c.Expose) > 0 {
		h.Set("Access-Control-Expose-Headers", strings.Join(c.Expose, ", "))
	}
	return true
}

func (s *requestState) handlePreflight(w http.ResponseWriter, req *http.Request) bool {
	c := s.policy.CORS
	if c == nil || req.Method != "OPTIONS" || req.Header.Get("Origin") == "" || req.Header.Get("Access-Control-Request-Method") == "" {
		return false
	}
	s.preflight = true
	methods := c.Methods
	if len(methods) == 0 {
		methods = []string{"GET", "HEAD", "POST", "OPTIONS"}
	}
	h := w.Header()
	h.Add("Vary", "Access-Control-Request-Headers")
	h.Add("Vary", "Access-Control-Request-Method")
	if !s.corsHeaders(h) || !slices.Contains(methods, req.Header.Get("Access-Control-Request-Method")) {
		http.Error(w, "CORS preflight denied", 403)
		return true
	}
	for _, line := range req.Header.Values("Access-Control-Request-Headers") {
		for k := range strings.SplitSeq(line, ",") {
			if !slices.ContainsFunc(c.Headers, func(allowed string) bool { return strings.EqualFold(allowed, strings.TrimSpace(k)) }) {
				http.Error(w, "CORS header denied", 403)
				return true
			}
		}
	}
	h.Set("Access-Control-Allow-Methods", strings.Join(methods, ", "))
	if len(c.Headers) > 0 {
		h.Set("Access-Control-Allow-Headers", strings.Join(c.Headers, ", "))
	}
	if c.MaxAge > 0 {
		h.Set("Access-Control-Max-Age", strconv.Itoa(c.MaxAge))
	}
	w.WriteHeader(204)
	return true
}

func (r *route) authorize(w http.ResponseWriter, req *http.Request, s *requestState) bool {
	for _, fn := range r.modules {
		if !fn(w, req) {
			return false
		}
	}
	if s.handlePreflight(w, req) {
		return false
	}
	a := s.policy.Auth
	if a == nil {
		return true
	}
	timeout := a.TimeoutSec
	if timeout == 0 {
		timeout = 5
	}
	ctx, cancel := context.WithTimeout(req.Context(), time.Duration(timeout)*time.Second)
	defer cancel()
	auth, err := http.NewRequestWithContext(ctx, "GET", a.URL, nil)
	if err != nil {
		http.Error(w, "Invalid authorization service", 502)
		return false
	}
	for _, k := range []string{"Authorization", "Cookie", "User-Agent"} {
		for _, value := range req.Header.Values(k) {
			auth.Header.Add(k, value)
		}
	}
	waitingroom.StripCookies(auth.Header)
	stripPassCookie(auth.Header)
	auth.Header.Set("X-Original-URI", req.URL.RequestURI())
	auth.Header.Set("X-Original-Method", req.Method)
	auth.Header.Set("X-Forwarded-Host", req.Host)
	auth.Header.Set("X-Forwarded-Proto", s.vars.value("scheme"))
	auth.Header.Set("X-Real-IP", s.ip)
	auth.Header.Set("Via", via)
	// The authentication service never receives the origin client key and
	// redirects are not followed.
	resp, err := r.authTransport.RoundTrip(auth)
	if err != nil {
		http.Error(w, "Authorization service unavailable", 502)
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		s.authHeaders = resp.Header
		return true
	}
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		if resp.StatusCode == 401 {
			for _, value := range resp.Header.Values("WWW-Authenticate") {
				w.Header().Add("WWW-Authenticate", value)
			}
		}
		http.Error(w, http.StatusText(resp.StatusCode), resp.StatusCode)
		return false
	}
	http.Error(w, "Unexpected authorization response", 502)
	return false
}

// For chunked uploads enforce a configured maximum before forwarding even a
// prefix. A known Content-Length can stream directly unless buffering is on.
func prepareBody(req *http.Request, s *requestState) (func(), int) {
	opts := s.policy.Proxy
	if req.Body == nil || req.Body == http.NoBody {
		return nil, 0
	}
	if opts.MaxBodyBytes > 0 && req.ContentLength > opts.MaxBodyBytes {
		return nil, 413
	}
	app := s.location != nil && s.location.App != nil
	if opts.RequestBuffering != "on" && (req.ContentLength >= 0 || opts.MaxBodyBytes == 0 && !app) {
		return nil, 0
	}
	limit := opts.MaxBodyBytes
	if limit == 0 {
		limit = 1 << 30
	}
	src := io.LimitReader(req.Body, limit+1)
	const memory = 256 << 10
	head, err := io.ReadAll(io.LimitReader(src, memory+1))
	if err != nil {
		return nil, 400
	}
	var data io.ReaderAt = bytes.NewReader(head)
	size := int64(len(head))
	var cleanup func()
	if size > memory {
		file, err := os.CreateTemp("", "mogate-body-*")
		if err != nil {
			return nil, 507
		}
		cleanup = func() { file.Close(); os.Remove(file.Name()) }
		size, err = io.Copy(file, io.MultiReader(bytes.NewReader(head), src))
		if err != nil {
			return cleanup, 400
		}
		data = file
	}
	if size > limit {
		return cleanup, 413
	}
	req.Body = replay{io.NewSectionReader(data, 0, size), req.Body}
	req.ContentLength = size
	req.TransferEncoding = nil
	return cleanup, 0
}
