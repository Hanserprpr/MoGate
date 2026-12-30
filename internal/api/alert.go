package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"mogate/internal/model"
)

type alertKey struct{ site, attack string }

const maxAlertStates = 4096

type alertState struct {
	lastSent, windowStart time.Time
	count                 int
}

// Reserve a delivery before starting I/O. Slow webhooks cannot build an
// unbounded backlog or make subsequent proxy requests wait on the network.
type attackAlerts struct {
	mu        sync.Mutex
	settings  model.Settings
	states    map[alertKey]*alertState
	nextSweep time.Time
	inFlight  int
}

func (a *attackAlerts) configure(s model.Settings) {
	a.mu.Lock()
	defer a.mu.Unlock()
	model.NormalizeSettings(&s)
	if s.AlertMinIntervalSec <= 0 {
		s.AlertMinIntervalSec = 60
	}
	old := a.settings
	if s.AlertWebhookURL != old.AlertWebhookURL || !s.AlertEnabled || (!s.AlertOnAttack && !s.AlertOnVibeBan) {
		a.states = nil
	} else if s.AlertOnAttack != old.AlertOnAttack || s.AlertBurstWindowSec != old.AlertBurstWindowSec ||
		s.AlertBurstThreshold != old.AlertBurstThreshold || !slices.Equal(s.AlertAttackTypes, old.AlertAttackTypes) {
		// Pending events belong to the old policy. Keep delivery throttles.
		for _, state := range a.states {
			state.count = 0
		}
	}
	a.nextSweep = time.Time{}
	a.settings = s
}

func (a *attackAlerts) publish(e model.AttackEvent) {
	if e.Action != "blocked" && e.RuleID != "vibe-adaptive-ban" {
		return
	}
	// Match the reserved, local self-test route. A header supplied by a
	// remote client must never be sufficient to silence notifications.
	if e.Headers[http.CanonicalHeaderKey("X-MoGate-Self-Test")] != "" {
		path, _, _ := strings.Cut(e.URI, "?")
		ip, _ := netip.ParseAddr(e.ClientIP)
		if path == "/__mogate_selftest__" && ip.IsLoopback() {
			return
		}
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.settings
	if !s.AlertEnabled || s.AlertWebhookURL == "" || a.inFlight >= 16 {
		return
	}
	key := alertKey{e.SiteID, e.AttackType}
	if e.NodeID != "" {
		key.site = e.NodeID + "\x00" + e.SiteID
	}
	vibe := s.AlertOnVibeBan && e.RuleID == "vibe-adaptive-ban"
	if vibe {
		key.attack = "vibe-ban"
	} else if !s.AlertOnAttack || e.Action != "blocked" || (len(s.AlertAttackTypes) > 0 &&
		!slices.ContainsFunc(s.AlertAttackTypes, func(name string) bool { return alertMatches(name, e) })) {
		return
	}
	now := time.Now()
	interval := time.Duration(s.AlertMinIntervalSec) * time.Second
	window := time.Duration(s.AlertBurstWindowSec) * time.Second
	burst := !vibe && s.AlertBurstThreshold > 1
	state := a.states[key]
	if !burst && state != nil && now.Sub(state.lastSent) < interval {
		return
	}
	full := state == nil && len(a.states) >= maxAlertStates
	if full || !now.Before(a.nextSweep) {
		var oldest alertKey
		var pending *alertState
		for k, state := range a.states {
			if now.Sub(state.lastSent) >= interval && (state.count == 0 || now.Sub(state.windowStart) >= window) {
				delete(a.states, k)
			} else if full && state.lastSent.IsZero() && (pending == nil || state.windowStart.Before(pending.windowStart)) {
				oldest, pending = k, state
			}
		}
		// Never displace a delivery throttle to admit a new label.
		if full && len(a.states) >= maxAlertStates && pending != nil {
			delete(a.states, oldest)
		}
		a.nextSweep = now.Add(min(interval, window, time.Minute))
		state = a.states[key]
	}
	if state == nil {
		// An external event source may supply arbitrary site and attack labels.
		if len(a.states) >= maxAlertStates {
			return
		}
		if a.states == nil {
			a.states = make(map[alertKey]*alertState)
		}
		state = &alertState{}
		a.states[key] = state
	}
	if burst {
		if state.count == 0 || now.Sub(state.windowStart) >= window {
			state.windowStart, state.count = now, 0
		}
		state.count++
		if state.count < s.AlertBurstThreshold || now.Sub(state.lastSent) < interval {
			return
		}
	}
	count := state.count
	state.lastSent, state.count = now, 0
	a.inFlight++
	go func(event model.AttackSummary) {
		defer func() {
			a.mu.Lock()
			a.inFlight--
			a.mu.Unlock()
		}()
		// Omit payloads, request URLs, headers and bodies from third-party notifications.
		title := "已拦截攻击"
		if vibe {
			title = "Vibe Guard 自动封禁"
		} else if count > 1 {
			title = fmt.Sprintf("%d 秒内已拦截 %d 次攻击", s.AlertBurstWindowSec, count)
		}
		message := fmt.Sprintf("墨关 MoGate %s %.96q\n站点 %.96q (%.96q)\n来源 %.64q\n引擎 %.64q · 规则 %.96q\n事件 %.96q · %s",
			title, event.AttackType, event.SiteName, event.SiteID, event.ClientIP, event.Engine, event.RuleID, event.ID, event.Timestamp.UTC().Format(time.RFC3339))
		if event.NodeName != "" {
			message += "\n节点 " + auditLabel(event.NodeName)
		}
		if err := sendWebhook(context.Background(), s, message); err != nil {
			log.Printf("attack webhook: %v", err)
		}
	}(e.Summary())
}

var webhookClient = &http.Client{
	Timeout:       5 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// Test notifications and real alerts use the same payload and transport.
func sendWebhook(ctx context.Context, v model.Settings, message string) error {
	payload := map[string]any{"message": message}
	switch v.AlertWebhookType {
	case "feishu":
		payload = map[string]any{"msg_type": "text", "content": map[string]string{"text": message}}
	case "dingtalk", "wecom":
		payload = map[string]any{"msgtype": "text", "text": map[string]string{"content": message}}
	case "telegram":
		payload = map[string]any{"text": message}
	}
	data, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.AlertWebhookURL, bytes.NewReader(data))
	if err != nil {
		return bad("invalid webhook URL")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := webhookClient.Do(req)
	if err != nil {
		// net/http errors can include a secret webhook URL.
		return &clientError{502, "webhook request failed"}
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return &clientError{502, fmt.Sprintf("webhook returned %d", resp.StatusCode)}
	}
	return nil
}

// Coalesce refreshes while a previous check is waiting on the webhook.
func (s *Server) scheduleCertCheck() {
	select {
	case s.certCheck <- struct{}{}:
	default:
	}
}
func (s *Server) watchCertificates() {
	tick := time.NewTicker(6 * time.Hour)
	defer tick.Stop()
	for {
		select {
		case <-s.Store.Closing():
			return
		case <-s.certCheck:
		case <-tick.C:
		}
		s.checkCertificates()
	}
}
func (s *Server) checkCertificates() {
	s.alerts.mu.Lock()
	settings := s.alerts.settings
	s.alerts.mu.Unlock()
	if !settings.AlertEnabled || settings.AlertWebhookURL == "" || (settings.AlertOnCertExpiry != nil && !*settings.AlertOnCertExpiry) {
		return
	}
	sites, err := s.Store.Sites()
	if err != nil {
		log.Printf("certificate check: %v", err)
		return
	}
	view := observationView{server: s}
	for _, site := range sites {
		select {
		case <-s.Store.Closing():
			return
		default:
		}
		if !site.TLSEnabled {
			continue
		}
		status := view.certificate(context.Background(), site, "")
		if !status.ExpiringSoon {
			continue
		}
		claimed, err := s.Store.ClaimCertAlert(site.ID, time.Now())
		if err != nil {
			log.Printf("certificate alert reservation: %v", err)
			continue
		}
		if !claimed {
			continue
		}
		msg := fmt.Sprintf("墨关 MoGate HTTPS 证书临期提醒\n站点 %.96q (%.96q)\n到期时间 %s", site.Name, site.ID, status.ExpiresAt)
		if err := sendWebhook(context.Background(), settings, msg); err != nil {
			log.Printf("certificate webhook: %v", err)
		}
	}
}

// Virtual patch hits were reported as "WAF" before they had their own types.
// Keep existing alert filters working.
func alertMatches(name string, e model.AttackEvent) bool {
	return strings.EqualFold(name, e.AttackType) ||
		e.Engine == "coraza" && strings.EqualFold(name, "WAF") && (e.AttackType == "VirtualPatch" || e.AttackType == "Exposure")
}
