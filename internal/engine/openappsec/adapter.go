// Package openappsec normalizes authenticated webhooks and Nano-Agent JSON logs.
// Enforcement happens at the attachment. Ingestion cannot stop an HTTP request.
package openappsec

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mogate/internal/model"
)

const maxAlert = 64 << 10

var sensitiveParameter = regexp.MustCompile(`(?i)authorization|cookie|token|password|passwd|passphrase|secret|api[-_]?key|session|credential|csrf|signature|\b(auth|pwd|key)\b`)

var (
	ErrDisabled = errors.New("open-appsec is disabled")
	ErrFiltered = errors.New("open-appsec alert below threshold or not a detection")
	errInvalid  = errors.New("invalid open-appsec JSON alert")
)

type Adapter struct {
	config  atomic.Pointer[model.OpenAppSecConfig]
	active  atomic.Bool
	mu      sync.Mutex
	ctx     context.Context
	publish func(model.AttackEvent)
	cancel  context.CancelFunc
	done    chan struct{}
}

func (a *Adapter) Status() string {
	if cfg := a.config.Load(); cfg == nil || !cfg.Enabled {
		return "disabled"
	}
	if a.active.Load() {
		return "running"
	}
	return "standby"
}

func (a *Adapter) Ingest(r *http.Request) (model.AttackEvent, error) {
	cfg := a.config.Load()
	if cfg == nil || !cfg.Enabled {
		return model.AttackEvent{}, ErrDisabled
	}
	if r == nil || r.Body == nil {
		return model.AttackEvent{}, errInvalid
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxAlert+1))
	if err != nil || len(body) > maxAlert {
		return model.AttackEvent{}, errInvalid
	}
	return normalize(body, cfg)
}

// Only decode allowlisted fields. Never copy raw headers or body from the agent.
type agentData struct {
	SourceIP            string
	AssetID             string
	AssetName           string
	HTTPHostName        string
	HTTPMethod          string
	HTTPUriPath         string
	MatchedParameter    string
	HTTPUserAgent       string
	SecurityAction      string
	RuleID              string
	RuleName            string
	WaapIncidentType    string
	WaapIncidentDetails string
	MatchedSample       string
	EventConfidence     json.RawMessage
	WaapFinalScore      *float64
}

func (d *agentData) score() (float64, error) {
	// Agent confidence is ordinal. Map it explicitly to the configured [0,1]
	// interval, falling back to the agent's 0..1000 score if no label is set.
	if len(d.EventConfidence) == 0 {
		if d.WaapFinalScore != nil {
			return *d.WaapFinalScore / 1000, nil
		}
		return 0, nil
	}
	var label string
	if err := json.Unmarshal(d.EventConfidence, &label); err != nil {
		var n float64
		err := json.Unmarshal(d.EventConfidence, &n)
		return n, err
	}
	switch strings.ToLower(strings.TrimSpace(label)) {
	case "very high", "critical":
		return 1, nil
	case "high":
		return .8, nil
	case "medium":
		return .5, nil
	case "low":
		return .25, nil
	case "very low":
		return .1, nil
	}
	return 0, errInvalid
}

func normalize(body []byte, cfg *model.OpenAppSecConfig) (model.AttackEvent, error) {
	var alert struct {
		model.AttackSummary
		SourceIP       string     `json:"source_ip"`
		Score          *float64   `json:"ml_score"`
		Path           string     `json:"path"`
		Confidence     *float64   `json:"confidence"`
		UserAgent      string     `json:"user_agent"`
		MatchedPayload string     `json:"matched_payload"`
		EventData      *agentData `json:"eventData"`
	}
	if json.Unmarshal(body, &alert) != nil {
		return model.AttackEvent{}, errInvalid
	}
	if d := alert.EventData; d != nil {
		switch strings.ToLower(d.SecurityAction) {
		case "prevent", "prevented", "block", "blocked", "detect", "detected":
		default:
			return model.AttackEvent{}, ErrFiltered // telemetry and access logs
		}
		score, err := d.score()
		if err != nil {
			return model.AttackEvent{}, errInvalid
		}
		alert.AttackSummary = model.AttackSummary{
			ClientIP: d.SourceIP, SiteID: d.AssetID, SiteName: d.AssetName,
			Method: d.HTTPMethod, Host: d.HTTPHostName, URI: cmp.Or(d.HTTPUriPath, "/"),
			RuleID: d.RuleID, RuleMsg: cmp.Or(d.WaapIncidentDetails, d.RuleName),
			Action: d.SecurityAction, MLScore: score, AttackType: d.WaapIncidentType,
		}
		alert.MatchedPayload, alert.UserAgent = d.MatchedSample, d.HTTPUserAgent
		if sensitiveParameter.MatchString(d.MatchedParameter) {
			alert.MatchedPayload = "[redacted]"
		}
	} else {
		alert.ClientIP = cmp.Or(alert.ClientIP, alert.SourceIP)
		alert.URI = cmp.Or(alert.URI, alert.Path, "/")
		// Require an explicit score even when the threshold is zero. In
		// particular, never ingest MoGate's own CrowdSec feedback JSONL.
		score := cmp.Or(alert.Score, alert.Confidence)
		if score == nil {
			return model.AttackEvent{}, errInvalid
		}
		alert.MLScore = *score
	}

	// Agent logs may include access tokens or other credentials in queries.
	alert.URI, _, _ = strings.Cut(alert.URI, "?")
	addr, err := netip.ParseAddr(alert.ClientIP)
	if err != nil || addr.Zone() != "" {
		return model.AttackEvent{}, errors.New("invalid client_ip")
	}
	if alert.MLScore < 0 || alert.MLScore > 1 {
		return model.AttackEvent{}, errors.New("invalid ml_score")
	}
	if alert.MLScore < cfg.ConfidenceThreshold {
		return model.AttackEvent{}, ErrFiltered
	}
	// A simplified webhook may omit action. Never upgrade an explicit
	// detect-only report to a confirmed prevention.
	action := "observed"
	if cfg.Mode == "prevent" {
		switch strings.ToLower(alert.Action) {
		case "", "prevent", "prevented", "block", "blocked":
			action = "blocked"
		}
	}
	if alert.StatusCode < 100 || alert.StatusCode > 599 {
		alert.StatusCode = http.StatusOK
		if action == "blocked" {
			alert.StatusCode = http.StatusForbidden
		}
	}
	return model.AttackEvent{
		ID: model.NewID("evt"), Timestamp: time.Now().UTC(),
		SiteID: alert.SiteID, SiteName: alert.SiteName, ClientIP: addr.Unmap().String(), Country: alert.Country,
		Method: alert.Method, Host: alert.Host, URI: alert.URI, Engine: "openappsec", AttackType: cmp.Or(alert.AttackType, "ML"),
		RuleID: alert.RuleID, RuleMsg: alert.RuleMsg, MLScore: alert.MLScore, Action: action,
		StatusCode: alert.StatusCode, LatencyMS: alert.LatencyMS, UserAgent: alert.UserAgent,
		MatchedPayload: alert.MatchedPayload, Headers: map[string]string{},
	}, nil
}
