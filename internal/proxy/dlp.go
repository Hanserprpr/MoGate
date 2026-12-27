package proxy

import (
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"mogate/internal/model"
)

var (
	phoneRE    = regexp.MustCompile(`\b1[3-9][0-9]{9}\b`)
	idCardRE   = regexp.MustCompile(`\b[1-9][0-9]{16}[0-9Xx]\b`)
	bankCardRE = regexp.MustCompile(`\b(?:[0-9]{16,19}|(?:[0-9]{4}[ -]){3}[0-9]{4}(?:[ -][0-9]{1,3})?)\b`)
	emailRE    = regexp.MustCompile(`[a-zA-Z0-9_.%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	// Consume all PEM material, even if the origin omitted the closing marker.
	secretRE = regexp.MustCompile(`(?s)-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*?(?:-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|\z)|AKIA[0-9A-Z]{16}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|sbp_[a-f0-9]{40}|(?:sk|rk)_live_[0-9A-Za-z]{20,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|xox[baprs]-[0-9A-Za-z-]{10,}`)
	traceRE  = regexp.MustCompile(`(?i)(?:SQLSTATE\[|syntax error at or near|goroutine [0-9]+ \[running\]|Traceback \(most recent call last\)|java\.lang\.[\w.$]*Exception:)[^\r\n<"]*`)
)

func maskSecret(s string) string {
	if key, ok := strings.CutPrefix(s, "sk-"); ok {
		for _, prefix := range []string{"test", "your", "example", "placeholder", "demo"} {
			if strings.HasPrefix(key, prefix) {
				return s
			}
		}
		key = strings.TrimPrefix(strings.TrimPrefix(key, "ant-"), "proj-")
		if len(key) > 0 && strings.Trim(key, key[:1]) == "" {
			return s
		}
	}
	return "[REDACTED]"
}

func maskIDCard(s string) string {
	// GB 11643 birth date and MOD 11-2 check character.
	date, err := time.Parse("20060102", s[6:14])
	if err != nil || date.Year() < 1800 || date.After(time.Now()) {
		return s
	}
	sum := 0
	for i, weight := range [...]int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2} {
		sum += int(s[i]-'0') * weight
	}
	if !strings.EqualFold(s[17:], string("10X98765432"[sum%11])) {
		return s
	}
	return s[:6] + "********" + s[14:]
}

func maskBankCard(s string) string {
	digits := strings.ReplaceAll(strings.ReplaceAll(s, " ", ""), "-", "")
	// Luhn doubles every second digit, starting just before the check digit.
	sum := 0
	for i := len(digits) - 1; i >= 0; i-- {
		n := int(digits[i] - '0')
		if (len(digits)-i)%2 == 0 {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
	}
	if sum%10 != 0 || strings.Trim(digits, "0") == "" {
		return s
	}
	return digits[:4] + " **** **** " + digits[len(digits)-4:]
}

// PreviewDLP shares the live detectors, but always masks so the user can
// preview a disabled or blocking policy. Hit counts include repeated matches.
func PreviewDLP(text string, cfg model.DLPConfig) (types []string, masked string, hits int) {
	types = []string{}
	masked = text
	detect := func(enabled bool, kind string, pattern *regexp.Regexp, replace func(string) string) {
		if !enabled || !pattern.MatchString(masked) {
			return
		}
		before := hits
		masked = pattern.ReplaceAllStringFunc(masked, func(s string) string {
			replacement := replace(s)
			if replacement != s {
				hits++
			}
			return replacement
		})
		if hits != before {
			types = append(types, kind)
		}
	}
	// Handle composite values before their components (PEM, email local parts,
	// and ID numbers which could otherwise pass a card checksum).
	detect(cfg.DetectSecrets, "secret", secretRE, maskSecret)
	detect(cfg.DetectEmail, "email", emailRE, func(s string) string { return s[:1] + "***" + s[strings.IndexByte(s, '@'):] })
	detect(cfg.DetectIDCard, "id_card", idCardRE, maskIDCard)
	detect(cfg.DetectBankCard, "bank_card", bankCardRE, maskBankCard)
	detect(cfg.DetectPhone, "phone", phoneRE, func(s string) string { return s[:3] + "****" + s[7:] })
	detect(cfg.DetectStackTrace, "stack_trace", traceRE, func(string) string { return "[STACK TRACE REDACTED]" })
	return types, masked, hits
}

// limitDLPEncoding avoids negotiating formats the response scanner cannot
// inspect. Pick the highest allowed quality, breaking ties in client order.
func limitDLPEncoding(h http.Header) {
	h.Set("Accept-Encoding", preferredEncoding(h, "gzip", "br", "zstd"))
}

func preferredEncoding(h http.Header, allowed ...string) string {
	encoding, best := "identity", 0.0
	for _, value := range h.Values("Accept-Encoding") {
		for part := range strings.SplitSeq(value, ",") {
			name, options, _ := strings.Cut(part, ";")
			name = strings.ToLower(strings.TrimSpace(name))
			if name != "identity" && !slices.Contains(allowed, name) {
				continue
			}
			q := 1.0
			if options != "" {
				k, v, _ := strings.Cut(options, "=")
				var err error
				q, err = strconv.ParseFloat(strings.TrimSpace(v), 64)
				if !strings.EqualFold(strings.TrimSpace(k), "q") || err != nil || !(q > 0 && q <= 1) {
					continue
				}
			}
			if q > best {
				encoding, best = name, q
			}
		}
	}
	return encoding
}

func dlpMediaType(contentType string) bool {
	if contentType == "" {
		return true
	}
	media, _, err := mime.ParseMediaType(contentType)
	if err != nil || media == "text/event-stream" {
		return false
	}
	return strings.HasPrefix(media, "text/") || media == "application/json" || media == "application/xml" ||
		strings.HasSuffix(media, "+json") || strings.HasSuffix(media, "+xml") ||
		media == "application/javascript" || media == "application/x-www-form-urlencoded"
}

type dlpCounters struct {
	inspected, masked, blocked                atomic.Uint64
	truncated, skippedEncoding, strictBlocked atomic.Uint64
}

func (c *dlpCounters) recordRead(status dlpReadStatus, strict bool) {
	if c == nil {
		return
	}
	switch status {
	case dlpReadOK:
		c.inspected.Add(1)
		return
	case dlpReadOversized:
		c.truncated.Add(1)
	case dlpReadUnsupportedEncoding:
		c.skippedEncoding.Add(1)
	}
	if strict {
		c.recordStrictBlock()
	}
}

func (c *dlpCounters) recordStrictBlock() {
	if c != nil {
		c.strictBlocked.Add(1)
		c.blocked.Add(1)
	}
}

// DLPStats reports cumulative response counts across site reloads.
func (m *Manager) DLPStats() model.DLPStats {
	c := &m.dlpStats
	return model.DLPStats{
		Inspected: c.inspected.Load(), Masked: c.masked.Load(), Blocked: c.blocked.Load(),
		Truncated: c.truncated.Load(), SkippedEncoding: c.skippedEncoding.Load(), StrictBlocked: c.strictBlocked.Load(),
	}
}

const dlpStrictBlockPage = `<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>403 · 墨关 MoGate</title><h1>响应已被拦截</h1><p>无法完整检查响应，已按严格模式阻止本次响应。</p></html>`

const dlpBlockPage = `<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>403 · 墨关 MoGate</title><h1>响应已被拦截</h1><p>墨关 MoGate 检测到敏感信息，已阻止本次响应。</p></html>`

// applyDLP returns only category labels for audit. Neither raw nor masked
// response data should be copied into the attack log.
func applyDLP(resp *http.Response, cfg model.DLPConfig, counters ...*dlpCounters) ([]string, error) {
	var stats *dlpCounters
	if len(counters) != 0 {
		stats = counters[0]
	}
	// An origin may still send a fragment, including multipart/byteranges
	// which would otherwise skip the media type check.
	if cfg.Enabled && cfg.StrictMode && (resp.StatusCode == http.StatusPartialContent || resp.Header.Get("Content-Range") != "") {
		stats.recordStrictBlock()
		blockDLP(resp, "blocked-strict", dlpStrictBlockPage)
		return []string{"partial_strict"}, nil
	}
	if cfg.ErrorsOnly && resp.StatusCode < 400 {
		return nil, nil
	}
	if resp.Request != nil && resp.Request.URL != nil {
		uri := resp.Request.URL.Path
		// Existing default origins retain their historical backend-path
		// exclusions. A path rule can replace that path during forwarding.
		if state, ok := resp.Request.Context().Value(requestKey{}).(*requestState); ok && state.location != nil {
			uri = state.request.URL.Path
		}
		for _, prefix := range cfg.ExcludePaths {
			if strings.HasPrefix(uri, prefix) {
				return nil, nil
			}
		}
	}
	resp.Header.Del("X-MoGate-DLP")
	if !cfg.Enabled || resp.StatusCode < 200 || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified ||
		resp.Body == nil || (resp.Request != nil && resp.Request.Method == http.MethodHead) ||
		!dlpMediaType(resp.Header.Get("Content-Type")) {
		return nil, nil
	}
	limit := int64(cfg.MaxBodyKB) << 10
	if limit <= 0 {
		limit = protectLimit
	}
	payload, status, err := readBoundedPayloadWithLimit(resp, limit)
	if err != nil {
		return nil, err
	}
	stats.recordRead(status, cfg.StrictMode)
	if status != dlpReadOK && cfg.StrictMode {
		blockDLP(resp, "blocked-strict", dlpStrictBlockPage)
		if status == dlpReadOversized {
			return []string{"oversized_strict"}, nil
		}
		return []string{"encoding_strict"}, nil
	}
	switch status {
	case dlpReadOversized:
		resp.Header.Set("X-MoGate-DLP", "truncated")
		return []string{"truncated"}, nil
	case dlpReadUnsupportedEncoding:
		resp.Header.Set("X-MoGate-DLP", "skipped-encoding")
		return nil, nil
	}
	types, masked, hits := PreviewDLP(string(payload), cfg)
	if hits == 0 {
		return nil, nil
	}
	if cfg.Action == "block" {
		if stats != nil {
			stats.blocked.Add(1)
		}
		blockDLP(resp, "blocked", dlpBlockPage)
	} else {
		if stats != nil {
			stats.masked.Add(1)
		}
		resp.Header.Set("X-MoGate-DLP", "masked")
		resp.Trailer = nil
		resp.Header.Del("Trailer")
		replacePayload(resp, masked)
	}
	return types, nil
}

func blockDLP(resp *http.Response, mark, page string) {
	if resp.Body == nil {
		resp.Body = http.NoBody
	}
	resp.StatusCode, resp.Status = http.StatusForbidden, "403 Forbidden"
	resp.Header = make(http.Header)
	resp.Header.Set("Content-Type", "text/html; charset=utf-8")
	resp.Header.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox")
	resp.Header.Set("X-Content-Type-Options", "nosniff")
	resp.Header.Set("X-MoGate-DLP", mark)
	resp.Trailer = nil
	replacePayload(resp, page)
}
