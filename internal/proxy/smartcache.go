package proxy

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"mogate/internal/model"
)

func requiresOrigin(h http.Header) bool {
	for _, line := range h.Values("Cache-Control") {
		for token := range strings.SplitSeq(strings.ToLower(line), ",") {
			name, _, _ := strings.Cut(token, "=")
			switch strings.TrimSpace(name) {
			case "no-cache", "no-store", "max-age", "min-fresh":
				return true
			}
		}
	}
	return false
}

// Smart mode has no fallback lifetime. A positive limit only caps freshness
// explicitly granted by the origin. Reject ambiguous metadata conservatively.
func smartCacheTTL(h http.Header, cfg model.ProxyCache, now time.Time) (ttl, stale, age int) {
	if len(h.Values("Age")) > 1 || len(h.Values("Date")) > 1 || len(h.Values("X-Accel-Expires")) != 0 {
		return 0, 0, 0
	}
	if v := h.Values("Age"); len(v) == 1 {
		n, err := strconv.ParseUint(v[0], 10, 31)
		if err != nil {
			return 0, 0, 0
		}
		age = int(n)
	}
	date := now
	if v := h.Values("Date"); len(v) == 1 {
		d, err := http.ParseTime(v[0])
		if err != nil {
			return 0, 0, 0
		}
		date = d
		age = max(age, int(now.Sub(date)/time.Second))
	}
	stale = cfg.Stale
	maxAge, sharedAge := -1, -1
	for _, line := range h.Values("Cache-Control") {
		for token := range strings.SplitSeq(strings.ToLower(line), ",") {
			name, value, _ := strings.Cut(strings.TrimSpace(token), "=")
			name = strings.TrimSpace(name)
			switch name {
			case "no-store", "private", "no-cache":
				return 0, 0, 0
			case "must-revalidate", "proxy-revalidate":
				stale = 0
			case "max-age", "s-maxage":
				value = strings.TrimSpace(value)
				if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
					value = value[1 : len(value)-1]
				}
				n, err := strconv.ParseUint(value, 10, 31)
				if err != nil {
					return 0, 0, 0
				}
				if name == "s-maxage" {
					if sharedAge >= 0 {
						return 0, 0, 0
					}
					sharedAge, stale = int(n), 0
				} else {
					if maxAge >= 0 {
						return 0, 0, 0
					}
					maxAge = int(n)
				}
			default:
				// A comma inside a quoted extension is not a directive separator.
				if strings.Contains(token, `"`) {
					return 0, 0, 0
				}
			}
		}
	}
	switch {
	case sharedAge >= 0:
		ttl = sharedAge
	case maxAge >= 0:
		ttl = maxAge
	default:
		if len(h.Values("Expires")) != 1 {
			return 0, 0, 0
		}
		exp, err := http.ParseTime(h.Get("Expires"))
		if err != nil {
			return 0, 0, 0
		}
		ttl = int(exp.Sub(date) / time.Second)
	}
	ttl = min(cfg.SmartTTL, ttl-age)
	if ttl <= 0 {
		return 0, 0, 0
	}
	return ttl, stale, age
}
