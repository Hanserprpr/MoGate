// Package crowdsec consumes LAPI decisions off the request path and publishes
// immutable IP/CIDR indexes for the reverse proxy.
package crowdsec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mogate/internal/engine/challenge"
	"mogate/internal/model"
)

type Health struct {
	Status    string    `json:"status"`
	LastSync  time.Time `json:"last_sync"`
	LastError string    `json:"last_error,omitempty"`
}

type Bouncer struct {
	// Set once before Start. Never call back into the bouncer from this hook.
	OnChange func()
	Cache    *Cache
	config   atomic.Pointer[model.CrowdSecConfig]
	health   atomic.Pointer[Health]

	lifecycle sync.Mutex
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	operation sync.Mutex // serialize DELETE with stream fetch + publication
	fileMu    sync.Mutex
}

func Validate(c model.CrowdSecConfig) error {
	if !c.Enabled {
		return nil
	}
	u, err := url.Parse(c.LAPIURL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		(u.Scheme != "http" && u.Scheme != "https") || c.PollIntervalSec < 1 || int64(c.PollIntervalSec) > int64((1<<63-1)/time.Second) {
		return errors.New("invalid CrowdSec lapi_url or poll_interval_sec")
	}
	return nil
}

func (b *Bouncer) Start(ctx context.Context) {
	b.lifecycle.Lock()
	defer b.lifecycle.Unlock()
	if b.ctx != nil && b.ctx.Err() == nil {
		return
	}
	b.stop()
	b.ctx = ctx
	b.start()
}

func (b *Bouncer) Reload(c model.CrowdSecConfig) {
	b.lifecycle.Lock()
	defer b.lifecycle.Unlock()
	old := b.config.Load()
	if old != nil && *old == c {
		return
	}
	if b.Cache == nil {
		b.Cache = &Cache{}
	}
	if old != nil && old.Enabled == c.Enabled && old.LAPIURL == c.LAPIURL && old.APIKey == c.APIKey && old.PollIntervalSec == c.PollIntervalSec {
		b.config.Store(&c) // feedback-only change
		return
	}
	b.stop()
	if old != nil && old.Enabled && (!c.Enabled || old.LAPIURL != c.LAPIURL || old.APIKey != c.APIKey) {
		_ = b.Cache.Replace(nil)
	}
	b.config.Store(&c)
	b.start()
}

func (b *Bouncer) start() {
	c := b.config.Load()
	if c == nil || !c.Enabled {
		b.health.Store(&Health{Status: "disabled"})
		return
	}
	b.health.Store(&Health{Status: "degraded"})
	if err := Validate(*c); err != nil {
		b.failed(err)
		return
	}
	if b.ctx == nil {
		return
	}
	ctx, cancel := context.WithCancel(b.ctx)
	b.cancel = cancel
	b.wg.Go(func() {
		defer b.health.Store(&Health{Status: "disabled"})
		startup := true
		for ctx.Err() == nil {
			b.operation.Lock()
			prev, status := b.Cache.data.Load(), b.Status().Status
			err := b.poll(ctx, *c, startup)
			if err != nil {
				b.failed(err)
			} else {
				b.health.Store(&Health{Status: "running", LastSync: time.Now().UTC()})
			}
			b.operation.Unlock()
			if b.OnChange != nil && (prev != b.Cache.data.Load() || status != b.Status().Status) {
				b.OnChange()
			}
			// LAPI may already have advanced the cursor on a failed read.
			startup = err != nil
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Duration(c.PollIntervalSec) * time.Second):
			}
		}
	})
}

func (b *Bouncer) stop() {
	if b.cancel != nil {
		b.cancel()
		b.wg.Wait()
		b.cancel = nil
	}
}

func (b *Bouncer) Close() {
	b.lifecycle.Lock()
	defer b.lifecycle.Unlock()
	b.stop()
	b.ctx = nil
	b.health.Store(&Health{Status: "disabled"})
}

func (b *Bouncer) Status() Health {
	if h := b.health.Load(); h != nil {
		return *h
	}
	return Health{Status: "disabled"}
}

func (b *Bouncer) failed(err error) {
	b.health.Store(&Health{Status: "degraded", LastSync: b.Status().LastSync, LastError: err.Error()})
}

// Do not follow redirects with a privileged API key, even to another path.
var client = &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func request(ctx context.Context, c model.CrowdSecConfig, method, path string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.LAPIURL, "/")+"/v1/decisions/"+path, nil)
	if err != nil {
		return nil, err
	}
	if method == http.MethodDelete && os.Getenv("MOGATE_CROWDSEC_MACHINE_ID") != "" {
		token, err := machineToken(ctx, c.LAPIURL)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
	} else {
		req.Header.Set("X-Api-Key", c.APIKey)
	}
	req.Header.Set("User-Agent", "MoGate-CrowdSec-Bouncer/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("CrowdSec LAPI %s request failed", method)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		resp.Body.Close()
		return nil, fmt.Errorf("CrowdSec LAPI %s returned HTTP %d", method, resp.StatusCode)
	}
	return resp, nil
}

// Stock LAPI requires machine authentication for DELETE. Pin the credential
// destination independently of the console-editable stream URL. Login only
// on an explicit delete, without persisting tokens or returning error bodies.
func machineToken(ctx context.Context, base string) (string, error) {
	base = strings.TrimRight(base, "/")
	password := os.Getenv("MOGATE_CROWDSEC_MACHINE_PASSWORD")
	if base == "" || strings.TrimRight(os.Getenv("MOGATE_CROWDSEC_LAPI_URL"), "/") != base || password == "" {
		return "", errors.New("CrowdSec machine credentials or pinned LAPI URL missing or mismatched")
	}
	body, _ := json.Marshal(map[string]string{"machine_id": os.Getenv("MOGATE_CROWDSEC_MACHINE_ID"), "password": password})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/watchers/login", bytes.NewReader(body))
	if err != nil {
		return "", errors.New("invalid CrowdSec machine login URL")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "MoGate-CrowdSec-Bouncer/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", errors.New("CrowdSec machine login failed")
	}
	defer resp.Body.Close()
	var result struct {
		Token string `json:"token"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&result) != nil || result.Token == "" {
		return "", fmt.Errorf("CrowdSec machine login failed (HTTP %d)", resp.StatusCode)
	}
	return result.Token, nil
}

// LAPI uses numeric IDs and remaining durations. Some proxies encode IDs as
// strings. Preserve their precision and start the local expiry clock at sync.
type wireDecision struct {
	ID                                             json.RawMessage `json:"id"`
	Scope, Value, Type, Origin, Scenario, Duration string
}

func (item wireDecision) decision(deleted bool) (model.Decision, error) {
	switch strings.ToLower(item.Scope) {
	case "", "ip", "range":
	default:
		return model.Decision{}, nil
	}
	kind := strings.ToLower(item.Type)
	if !deleted && kind != "ban" && kind != "captcha" {
		return model.Decision{}, nil
	}
	id := string(item.ID)
	if strings.HasPrefix(id, "\"") {
		if err := json.Unmarshal(item.ID, &id); err != nil {
			return model.Decision{}, err
		}
	} else if _, err := strconv.ParseUint(id, 10, 64); err != nil {
		return model.Decision{}, errors.New("invalid LAPI decision id")
	}
	if id == "" || id == "." || id == ".." || strings.ContainsAny(id, "/\\\r\n") {
		return model.Decision{}, errors.New("invalid LAPI decision id")
	}
	return model.Decision{ID: id, Type: kind, Value: item.Value, Origin: item.Origin, Scenario: item.Scenario, Duration: item.Duration}, nil
}

func (b *Bouncer) poll(ctx context.Context, c model.CrowdSecConfig, startup bool) error {
	resp, err := request(ctx, c, http.MethodGet, "stream?startup="+strconv.FormatBool(startup))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return b.Cache.applyStream(resp.Body, startup)
}

// Bound both wire size and retained entries on a small host. Decode array
// elements individually so the full JSON body and wire structs aren't live
// alongside both the previous and the replacement prefix indexes.
const maxDecisions = model.MaxFleetDecisions

var errInvalidStream = errors.New("invalid or oversized CrowdSec LAPI stream")

func (c *Cache) applyStream(r io.Reader, startup bool) error {
	limited := &io.LimitedReader{R: r, N: 32 << 20}
	dec := json.NewDecoder(limited)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return errInvalidStream
	}
	var added, deleted []model.Decision
	recognized := false
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return errInvalidStream
		}
		var dst *[]model.Decision
		switch key {
		case "new":
			dst = &added
		case "deleted":
			dst = &deleted
		default:
			var ignored json.RawMessage
			if err := dec.Decode(&ignored); err != nil {
				return errInvalidStream
			}
			continue
		}
		recognized = true
		open, err := dec.Token()
		if err != nil {
			return errInvalidStream
		}
		if open == nil {
			continue
		} // LAPI also uses null for empty slices
		if open != json.Delim('[') {
			return errInvalidStream
		}
		for dec.More() {
			var wire wireDecision
			if err := dec.Decode(&wire); err != nil {
				return errInvalidStream
			}
			d, err := wire.decision(key == "deleted")
			if err != nil {
				return err
			}
			if d.ID == "" {
				continue
			}
			if len(*dst) >= maxDecisions {
				return errInvalidStream
			}
			*dst = append(*dst, d)
		}
		if tok, err := dec.Token(); err != nil || tok != json.Delim(']') {
			return errInvalidStream
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') || !recognized {
		return errInvalidStream
	}
	if _, err := dec.Token(); err != io.EOF || limited.N == 0 {
		return errInvalidStream
	}
	return c.merge(startup, added, deleted)
}

func (b *Bouncer) Delete(ctx context.Context, id string) (bool, error) {
	b.lifecycle.Lock()
	defer b.lifecycle.Unlock()
	b.operation.Lock()
	defer b.operation.Unlock()
	if b.Cache == nil || !b.Cache.has(id) {
		return false, nil
	}
	if c := b.config.Load(); c != nil && c.Enabled && !b.Status().LastSync.IsZero() {
		if id == "." || id == ".." {
			return false, errors.New("invalid LAPI decision id")
		}
		resp, err := request(ctx, *c, http.MethodDelete, url.PathEscape(id))
		if err != nil {
			b.failed(err)
			return false, err
		}
		resp.Body.Close()
	}
	return b.Cache.Delete(id), nil
}

func (b *Bouncer) Detect(site model.Site, r *http.Request, ip string, except func(string) bool) model.Verdict {
	c := b.config.Load()
	if c == nil || !c.Enabled || !site.Engines.CrowdSec {
		return model.Verdict{}
	}
	data := b.Cache.data.Load()
	if data == nil {
		return model.Verdict{}
	}
	rule, ok := data.bans.MatchExcept(ip, except)
	action := "block"
	if !ok {
		action = "challenge"
		rule, ok = data.captchas.MatchExcept(ip, func(id string) bool {
			return (except != nil && except(id)) || (r != nil && challenge.Passed(r, site, ip))
		})
	}
	if !ok {
		return model.Verdict{}
	}
	return model.Verdict{Engine: "crowdsec", AttackType: "CrowdSec", RuleID: rule.ID, RuleMsg: rule.Reason, MatchedPayload: ip, Action: action, StatusCode: http.StatusForbidden}
}
