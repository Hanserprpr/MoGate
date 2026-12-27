// Package cluster provides optional Redis coordination. SQLite remains the
// policy authority on each node. Pub/Sub carries invalidations, never secrets.
package cluster

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
	"mogate/internal/engine/ipfilter"
	"mogate/internal/model"
)

const channel = "mogate:policy:reload"

type Status struct {
	Enabled         bool   `json:"enabled"`
	Connected       bool   `json:"connected"`
	NodeID          string `json:"node_id"`
	ActiveNodes     int    `json:"active_nodes"`
	LastError       string `json:"last_error"`
	PlaintextRemote bool   `json:"plaintext_remote,omitempty"`
}

type Adapter struct {
	ipfilter.Filter
	cfg             model.ClusterConfig
	plaintextRemote bool
	client          *redis.Client
	status          atomic.Pointer[Status]
	cancel          context.CancelFunc
	notify          chan struct{}
	done            chan struct{}
}

// Keep the original address in cfg for Matches. Only the dialer needs the
// bare address, which can also be a Unix socket for plaintext connections.
func redisEndpoint(addr string) (string, bool) {
	addr = strings.TrimSpace(addr)
	if scheme, endpoint, ok := strings.Cut(addr, "://"); ok {
		switch strings.ToLower(scheme) {
		case "rediss":
			return endpoint, true
		case "redis":
			return endpoint, false
		}
	}
	return addr, false
}

func isLoopbackRedis(addr string) bool {
	addr, _ = redisEndpoint(addr)
	if strings.HasPrefix(addr, "/") {
		return true
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	return strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback()
}

// ValidateTLS checks the Redis transport settings without making a connection.
func ValidateTLS(cfg model.ClusterConfig) error {
	_, err := buildTLSConfig(cfg)
	return err
}

func buildTLSConfig(cfg model.ClusterConfig) (*tls.Config, error) {
	addr, secure := redisEndpoint(cfg.RedisAddr)
	if !cfg.TLSEnabled && !secure {
		return nil, nil
	}
	host, port, err := net.SplitHostPort(addr)
	n, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || host == "" || strings.ContainsAny(host, "/@?# \t\r\n") || portErr != nil || n == 0 {
		return nil, errors.New("Redis TLS requires a host:port address")
	}
	if cfg.TLSServerName != "" {
		host = cfg.TLSServerName
	}
	tc := &tls.Config{
		MinVersion: tls.VersionTLS12, ServerName: host,
		InsecureSkipVerify: cfg.TLSInsecureSkipVerify,
	}
	if cfg.TLSCACert != "" {
		tc.RootCAs = x509.NewCertPool()
		if !tc.RootCAs.AppendCertsFromPEM([]byte(cfg.TLSCACert)) {
			return nil, errors.New("invalid Redis TLS CA certificate bundle (expected PEM)")
		}
	}
	if cfg.TLSClientCert != "" || cfg.TLSClientKey != "" {
		if cfg.TLSClientCert == "" || cfg.TLSClientKey == "" {
			return nil, errors.New("Redis TLS client certificate and key must be provided together")
		}
		pair, err := tls.X509KeyPair([]byte(cfg.TLSClientCert), []byte(cfg.TLSClientKey))
		if err != nil {
			return nil, errors.New("invalid Redis TLS client certificate or private key")
		}
		tc.Certificates = []tls.Certificate{pair}
	}
	return tc, nil
}

func Start(cfg model.ClusterConfig, closing <-chan struct{}, bans func() ([]model.IPRule, error), reload func() error) *Adapter {
	if !cfg.Enabled {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	a := &Adapter{cfg: cfg, cancel: cancel, notify: make(chan struct{}, 1), done: make(chan struct{})}
	tc, err := buildTLSConfig(cfg)
	if err != nil {
		a.setStatus(0, "invalid Redis TLS configuration")
		cancel()
		close(a.done)
		return a
	}
	addr, _ := redisEndpoint(cfg.RedisAddr)
	if tc == nil && !isLoopbackRedis(cfg.RedisAddr) {
		a.plaintextRemote = true
		// Avoid logging credentials or control characters in malformed URLs.
		endpoint := addr
		if strings.ContainsAny(endpoint, "@/?#\r\n") {
			endpoint = "[invalid address]"
		}
		log.Printf("cluster: warning: connecting to remote Redis %s without TLS; enable cluster.tls_enabled for production", endpoint)
	}
	a.client = redis.NewClient(&redis.Options{
		Addr: addr, TLSConfig: tc, Password: cfg.RedisPassword, DB: cfg.RedisDB, PoolSize: 8, MaxActiveConns: 12,
		MaxRetries: -1, DialerRetries: 1, DialTimeout: 400 * time.Millisecond, ReadTimeout: 500 * time.Millisecond, WriteTimeout: 500 * time.Millisecond, ContextTimeoutEnabled: true,
	})
	a.setStatus(0, "connecting")
	go a.run(ctx, closing, bans, reload)
	return a
}

func (a *Adapter) Matches(cfg model.ClusterConfig) bool { return a != nil && a.cfg == cfg }
func (a *Adapter) DistributedCC() bool                  { return a != nil && a.cfg.DistributedCC }
func (a *Adapter) Close() {
	if a != nil {
		a.cancel()
	}
}
func (a *Adapter) Status() Status { return *a.status.Load() }
func (a *Adapter) setStatus(nodes int, msg string) {
	a.status.Store(&Status{
		Enabled: true, Connected: msg == "", NodeID: a.cfg.NodeID, ActiveNodes: nodes,
		LastError: msg, PlaintextRemote: a.plaintextRemote,
	})
}

// Coalesce bursts of writes without holding a control plane lock during I/O.
func (a *Adapter) Notify() {
	if a == nil {
		return
	}
	select {
	case a.notify <- struct{}{}:
	default:
	}
}

func (a *Adapter) run(ctx context.Context, closing <-chan struct{}, bans func() ([]model.IPRule, error), reload func() error) {
	defer close(a.done)
	defer a.client.Close()
	defer a.cancel()
	var messages <-chan *redis.Message
	var sub *redis.PubSub
	defer func() {
		if sub != nil {
			sub.Close()
		}
	}()
	interval := time.Duration(max(1, a.cfg.SyncIntervalSec)) * time.Second
	tick := time.NewTicker(interval)
	defer tick.Stop()
	beat := time.NewTicker(10 * time.Second)
	defer beat.Stop()
	pending := false
	refresh := func() {
		nodes, err := a.sync(ctx, bans)
		if err != nil {
			a.setStatus(0, "Redis synchronization failed")
			return
		}
		if messages == nil {
			sub = a.client.Subscribe(ctx, channel)
			if _, err := sub.ReceiveTimeout(ctx, time.Second); err != nil {
				sub.Close()
				a.setStatus(0, "Redis subscribe failed")
				return
			}
			messages = sub.Channel()
		}
		if pending {
			if a.client.Publish(ctx, channel, a.cfg.NodeID).Err() != nil {
				a.setStatus(0, "Redis publish failed")
				return
			}
			pending = false
		}
		a.setStatus(nodes, "")
	}
	refresh()
	for {
		select {
		case <-ctx.Done():
			return
		case <-closing:
			return
		case <-beat.C:
			if err := a.heartbeat(ctx); err != nil {
				a.setStatus(0, "Redis heartbeat failed")
			}
		case <-tick.C:
			refresh()
		case <-a.notify:
			pending = true
			refresh()
		case m, ok := <-messages:
			if !ok {
				messages = nil
				continue
			}
			if m.Payload != a.cfg.NodeID {
				refresh()
				if ctx.Err() == nil {
					if err := reload(); err != nil {
						log.Printf("cluster policy reload: %v", err)
					}
				}
			}
		}
	}
}

func (a *Adapter) heartbeat(ctx context.Context) error {
	return a.client.Set(ctx, "mogate:nodes:"+a.cfg.NodeID, "1", 30*time.Second).Err()
}

// Each node owns one field. Replacing its complete set also propagates early
// unbans and repairs changes made locally during a Redis outage.
func (a *Adapter) sync(ctx context.Context, load func() ([]model.IPRule, error)) (int, error) {
	if err := a.heartbeat(ctx); err != nil {
		return 0, err
	}
	rules, err := load()
	if err != nil {
		return 0, err
	}
	now := time.Now()
	var local []model.IPRule
	for _, r := range rules {
		if r.ListType == "blacklist" && (r.Source == "event" || r.ExpiresAt != nil) && (r.ExpiresAt == nil || r.ExpiresAt.After(now)) {
			local = append(local, r)
		}
	}
	payload, err := json.Marshal(local)
	if err != nil {
		return 0, err
	}
	if err = a.client.HSet(ctx, "mogate:bans", a.cfg.NodeID, payload).Err(); err != nil {
		return 0, err
	}
	nodes := map[string]bool{}
	it := a.client.Scan(ctx, 0, "mogate:nodes:*", 100).Iterator()
	for it.Next(ctx) {
		nodes[it.Val()[len("mogate:nodes:"):]] = true
	}
	if err = it.Err(); err != nil {
		return 0, err
	}
	var remote []model.IPRule
	for node := range nodes {
		if node == a.cfg.NodeID {
			continue
		}
		raw, e := a.client.HGet(ctx, "mogate:bans", node).Bytes()
		if e == redis.Nil {
			continue
		}
		if e != nil {
			return 0, e
		}
		var list []model.IPRule
		if e = json.Unmarshal(raw, &list); e != nil {
			return 0, e
		}
		for _, r := range list {
			if r.ListType == "blacklist" && (r.ExpiresAt == nil || r.ExpiresAt.After(now)) {
				remote = append(remote, r)
			}
		}
	}
	if err = a.Filter.Reload(remote); err != nil {
		return 0, err
	}
	return len(nodes), nil
}
