package model

import "time"

// RequestTiming records a single request. A missing phase is not a zero-duration measurement.
type RequestTiming struct {
	AI                          AISample
	Total, WAF, Origin          time.Duration
	WAFMeasured, OriginMeasured bool
	Kind                        string
	Status                      int
}

// TimingBucket is a sparse, mergeable snapshot, not a list of request details.
// The totals exclude old samples whose traffic counter had no timing breakdown.
type TimingBucket struct {
	AIObserved     int64               `json:"ai_observed,omitempty"`
	AI             map[string]AICounts `json:"ai,omitempty"`
	Normal         int64               `json:"normal"`
	NormalNS       int64               `json:"normal_ns"`
	WAFSamples     int64               `json:"waf_samples,omitempty"`
	WAFNS          int64               `json:"waf_ns,omitempty"`
	OriginSamples  int64               `json:"origin_samples,omitempty"`
	OriginNS       int64               `json:"origin_ns,omitempty"`
	WebSocket      int64               `json:"websocket,omitempty"`
	SSE            int64               `json:"sse,omitempty"`
	LongPoll       int64               `json:"long_poll,omitempty"`
	LongNS         int64               `json:"long_ns,omitempty"`
	ClientClosed   int64               `json:"client_closed,omitempty"`
	GatewayTimeout int64               `json:"gateway_timeout,omitempty"`
	Histogram      map[uint16]int64    `json:"histogram,omitempty"`
}

type TimingSummary struct {
	Normal         int64   `json:"normal"`
	AvgMS          float64 `json:"avg_ms"`
	P50MS          float64 `json:"p50_ms"`
	P95MS          float64 `json:"p95_ms"`
	P99MS          float64 `json:"p99_ms"`
	WAFSamples     int64   `json:"waf_samples"`
	WAFMS          float64 `json:"waf_ms"`
	OriginSamples  int64   `json:"origin_samples"`
	OriginMS       float64 `json:"origin_ms"`
	WebSocket      int64   `json:"websocket"`
	SSE            int64   `json:"sse"`
	LongPoll       int64   `json:"long_poll"`
	AvgLongMS      float64 `json:"avg_long_ms"`
	ClientClosed   int64   `json:"client_closed"`
	GatewayTimeout int64   `json:"gateway_timeout"`
}
