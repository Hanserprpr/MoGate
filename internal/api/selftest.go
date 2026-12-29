package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"mogate/internal/model"
	"mogate/internal/storage"
)

// Fixed, harmless CRS fixtures are sent only to the reserved local route.
// Exercise the scanner rule through User-Agent, all other groups through ARGS.
var testMarkers = map[string]string{
	"sqli":    "1 OR 2=2",
	"xss":     "<script>/* mogate */</script>",
	"lfi":     "../mogate-test.txt",
	"rce":     "; echo mogate",
	"scanner": "Nikto/2.1.6",
}

func (s *Server) selfTest(r *http.Request) (any, error) {
	var req model.TestRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if req.SiteID == "" || len(req.Vectors) == 0 || len(req.Vectors) > len(testMarkers) {
		return nil, bad("site_id and 1 to 5 test vectors are required")
	}
	for _, vector := range req.Vectors {
		if _, ok := testMarkers[vector]; !ok {
			return nil, bad("unsupported test vector")
		}
	}
	sites, err := s.Store.Sites()
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(sites, func(site model.Site) bool { return site.ID == req.SiteID })
	if i < 0 {
		return nil, storage.ErrNotFound
	}
	site := sites[i]
	if site.Stream != nil {
		return nil, bad("四层透传不执行 HTTP 自检")
	}
	if !site.Enabled || len(site.Domains) == 0 {
		return nil, bad("site is not listening")
	}

	// The site domain is only a virtual host and SNI value. Never use it
	// for dialing, follow redirects, or inherit HTTP_PROXY from the host.
	host := testHost(site.Domains)
	address := s.proxy.LoopbackAddress(site, host)
	if address == "" {
		return nil, bad("该站点没有可供本机自检的回环监听地址")
	}
	port := strconv.Itoa(site.ListenPort)
	target := url.URL{Scheme: "http", Host: net.JoinHostPort(address, port), Path: "/__mogate_selftest__"}
	transport := &http.Transport{DisableCompression: true}
	if site.TLSEnabled {
		target.Scheme = "https"
		leaf, err := s.proxy.LocalLeaf(r.Context(), site, host)
		if err != nil {
			return nil, bad("site certificate unavailable or invalid")
		}
		transport.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12, ServerName: host,
			// Pin the exact configured leaf, including self-signed demo certs.
			InsecureSkipVerify: true,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 || !bytes.Equal(cs.PeerCertificates[0].Raw, leaf) {
					return errors.New("unexpected local site certificate")
				}
				return nil
			},
		}
	}
	client := &http.Client{
		Transport: transport, Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	results := make([]model.TestResult, 0, len(req.Vectors))
	for _, vector := range req.Vectors {
		payload := testMarkers[vector]
		target.RawQuery = ""
		agent := "MoGate-SelfTest/1.0"
		if vector == "scanner" {
			agent = payload
		} else {
			target.RawQuery = url.Values{"q": {payload}}.Encode()
		}
		probe, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
		if err != nil {
			return nil, err
		}
		probe.Host = net.JoinHostPort(host, port)
		probe.Header.Set("User-Agent", agent)
		probe.Header.Set("Accept", "*/*")
		release := s.proxy.MarkSelfTest(probe, site.ID, vector)
		start := time.Now()
		resp, err := client.Do(probe)
		release()
		if err != nil {
			return nil, fmt.Errorf("local data plane self-test: %w", err)
		}
		latency := time.Since(start)
		if resp.ContentLength >= 0 && resp.ContentLength <= 4096 {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		}
		resp.Body.Close()
		engine := resp.Header.Get("X-MoGate-Engine")
		results = append(results, model.TestResult{
			Vector: vector, Payload: payload, StatusCode: resp.StatusCode,
			Blocked: resp.StatusCode >= 400 && engine != "" && resp.Header.Get("X-MoGate-Event-ID") != "",
			Engine:  engine, RuleID: resp.Header.Get("X-MoGate-Rule-ID"),
			LatencyMS: float64(latency) / float64(time.Millisecond),
		})
	}
	return map[string]any{"results": results}, nil
}

// Prefer a concrete DNS name for TLS. A unique label avoids shadowing a
// configured wildcard with an exact virtual host on the same port.
func testHost(domains []string) string {
	for _, domain := range domains {
		name := strings.TrimSuffix(strings.TrimSpace(domain), ".")
		if !strings.Contains(name, "*") && net.ParseIP(strings.Trim(name, "[]")) == nil {
			return name
		}
	}
	name := strings.Trim(strings.TrimSpace(domains[0]), "[]")
	if strings.HasPrefix(name, "*") {
		return model.NewID("selftest") + strings.TrimPrefix(name, "*")
	}
	return name
}
