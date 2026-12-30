package proxy

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"mogate/internal/engine/geoip"
	"mogate/internal/model"
)

func validateSitePolicies(site model.Site) error {
	if err := site.BotMonitor.Validate(); err != nil {
		return err
	}
	if !site.BotChallenge.Valid() {
		return fmt.Errorf("invalid bot_challenge mode, difficulty (12-22) or ttl_sec")
	}
	if site.DLP.Action != "mask" && site.DLP.Action != "block" {
		return fmt.Errorf("invalid dlp.action")
	}
	if kb := site.DLP.MaxBodyKB; kb != 0 && (kb < 64 || kb > 10240) {
		return fmt.Errorf("invalid dlp.max_body_kb (expected 0 or 64-10240)")
	}
	return geoip.Validate(site.Geo)
}

// Response policies are configured against the public request path, before
// prefix replacement. Static and upstream responses share the same checks.
func (r *route) inspectResponse(resp *http.Response) error {
	publicPath := resp.Request.URL.Path
	state, _ := resp.Request.Context().Value(requestKey{}).(*requestState)
	if state != nil && state.request != nil {
		publicPath = state.request.URL.Path
	}
	err := inspectDLP(resp, r.site, r.dlpStats)
	mark := resp.Header.Get("X-MoGate-DLP")
	if r.hideEngine {
		resp.Header.Del("X-MoGate-DLP")
	}
	if err != nil || mark == "blocked" || mark == "blocked-strict" {
		return err
	}
	if state != nil && (state.presence || state.prompt) {
		cfg := r.site.DynamicEncrypt
		if err := insertPresence(resp, state, cfg.Enabled && cfg.EncryptHTML); err != nil {
			return err
		}
	}
	return protectResponse(resp, r.site, publicPath)
}

// ModifyResponse runs synchronously on the forwarding goroutine. Never log
// origin content or read the original request body again on a response hit.
func inspectDLP(resp *http.Response, site model.Site, stats *dlpCounters) error {
	if site.Mode == "bypass" || !site.DLP.Enabled {
		return nil
	}
	types, err := applyDLP(resp, site.DLP, stats)
	if err != nil || len(types) == 0 || resp.Request == nil {
		return err
	}
	state, _ := resp.Request.Context().Value(requestKey{}).(*requestState)
	if state == nil {
		return nil
	}
	r := state.request
	code, _ := geoip.Lookup(state.ip)
	e := model.AttackEvent{
		ID: model.NewID("evt"), Timestamp: state.start.UTC(), SiteID: site.ID, SiteName: site.Name,
		ClientIP: state.ip, Country: code, Method: clip(r.Method, 64), Host: r.Host, URI: safeURI(r.URL),
		Engine: "dlp", AttackType: "DataLeak", RuleID: "dlp-" + types[0], RuleMsg: "响应敏感信息 · " + strings.Join(types, ", "),
		StatusCode: resp.StatusCode, Action: "observed", LatencyMS: float64(time.Since(state.start)) / float64(time.Millisecond),
	}
	switch types[0] {
	case "truncated":
		e.RuleID, e.RuleMsg = "dlp-truncated", "响应体积超出 DLP 检测上限，未完整扫描"
	case "oversized_strict":
		e.RuleID, e.RuleMsg = "dlp-strict-limit", "响应体积超出 DLP 检测上限，严格模式已拦截"
	case "encoding_strict":
		e.RuleID, e.RuleMsg = "dlp-strict-encoding", "响应编码不支持或解压失败，严格模式已拦截"
	}
	switch resp.Header.Get("X-MoGate-DLP") {
	case "blocked", "blocked-strict":
		state.blocked = true
		e.Action = "blocked"
	}
	attachFingerprint(r, &e)
	publishEvent(state.sink, &e)
	state.eventID.Store(&e.ID)
	resp.Header.Set("X-MoGate-Event-ID", e.ID)
	resp.Header.Set("X-MoGate-Engine", e.Engine)
	resp.Header.Set("X-MoGate-Rule-ID", e.RuleID)

	return nil
}

type dlpReadStatus uint8

const (
	dlpReadOK dlpReadStatus = iota
	dlpReadOversized
	dlpReadUnsupportedEncoding
)

func readBoundedPayload(resp *http.Response) ([]byte, error) {
	payload, _, err := readBoundedPayloadWithLimit(resp, protectLimit)
	return payload, err
}

// readBoundedPayloadWithLimit leaves resp.Body replayable. The wire size and decoded
// size are independently bounded. Malformed or oversized bodies retain the
// original content encoding and bytes, even for a chunked origin response.
func readBoundedPayloadWithLimit(resp *http.Response, limit int64) ([]byte, dlpReadStatus, error) {
	if resp.ContentLength > limit {
		return nil, dlpReadOversized, nil
	}
	encoding := strings.ToLower(strings.TrimSpace(strings.Join(resp.Header.Values("Content-Encoding"), ",")))
	switch encoding {
	case "", "identity", "gzip", "br", "zstd":
	default:
		return nil, dlpReadUnsupportedEncoding, nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, dlpReadOK, fmt.Errorf("reading origin for response protection: %w", err)
	}
	resp.Body = replay{io.MultiReader(bytes.NewReader(raw), resp.Body), resp.Body}
	if int64(len(raw)) > limit {
		return nil, dlpReadOversized, nil
	}

	src := bytes.NewReader(raw)
	var reader io.Reader
	switch encoding {
	case "gzip":
		r, err := gzip.NewReader(src)
		if err != nil {
			return nil, dlpReadUnsupportedEncoding, nil
		}
		defer r.Close()
		reader = r
	case "br":
		reader = brotli.NewReader(src)
	case "zstd":
		// Permit a standard streaming window, but never let a frame's
		// advertised size trigger an unbounded allocation or a worker pool.
		r, err := zstd.NewReader(src, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true),
			zstd.WithDecoderMaxMemory(max(8<<20, uint64(limit))), zstd.WithDecodeBuffersBelow(0))
		if err != nil {
			return nil, dlpReadUnsupportedEncoding, nil
		}
		defer r.Close()
		reader = r
	default:
		return raw, dlpReadOK, nil
	}
	payload, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if int64(len(payload)) > limit {
		return nil, dlpReadOversized, nil
	}
	if err != nil {
		return nil, dlpReadUnsupportedEncoding, nil
	}
	return payload, dlpReadOK, nil
}
