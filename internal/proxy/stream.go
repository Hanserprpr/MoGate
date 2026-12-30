package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mogate/internal/model"
)

// Streams own a transport port, not an HTTP virtual host. No HTTP rules,
// credential cookies or TLS termination are applied to opaque bytes.
type streamKey struct {
	protocol string
	endpoint
}
type streamSocket struct {
	stopped atomic.Bool
	tcp     net.Listener
	udp     *net.UDPConn
	rule    atomic.Pointer[streamRule]
	wg      sync.WaitGroup
}
type streamRule struct {
	siteID                             string
	cfg                                model.StreamConfig
	ctx                                context.Context
	cancel                             context.CancelFunc
	allow                              []netip.Prefix
	sni                                map[string]string
	active, accepted, denied, up, down atomic.Int64
	queued                             atomic.Int64
	mu                                 sync.Mutex
	clients                            map[netip.AddrPort]chan []byte
}
type StreamStats struct {
	Active   int64 `json:"active"`
	Accepted int64 `json:"accepted"`
	Denied   int64 `json:"denied"`
	Upload   int64 `json:"upload"`
	Download int64 `json:"download"`
}

func (m *Manager) StreamStatus(id string) StreamStats {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, sock := range m.streams {
		r := sock.rule.Load()
		if r != nil && r.siteID == id {
			return StreamStats{r.active.Load(), r.accepted.Load(), r.denied.Load(), r.up.Load(), r.down.Load()}
		}
	}
	return StreamStats{}
}

func validateStreamSite(site model.Site) (*streamRule, error) {
	if err := model.ValidateListenAddresses(site.ListenAddresses); err != nil {
		return nil, err
	}
	if len(site.ListenAddresses) > 1 {
		return nil, errors.New("四层转发每个站点仅支持一个监听地址")
	}
	cfg := *site.Stream.Clone()
	if site.ListenPort < 1 || site.ListenPort > 65535 || cfg.Protocol != "tcp" && cfg.Protocol != "udp" {
		return nil, errors.New("四层转发需要 TCP 或 UDP 协议及有效端口")
	}
	if site.Web != nil || site.TLSEnabled || site.AutoTLS || site.ForceHTTPS || site.HTTP3Enabled ||
		site.Upstream != "" || len(site.Routes)+len(site.Upstreams) > 0 || site.CertPEM != "" || site.KeyPEM != "" ||
		site.BotMonitor.Mode == "observe" || site.AuthGate.Enabled || site.WSGRPCInspect || site.WaitingRoom.Enabled || site.DLP.Enabled || site.DynamicEncrypt.Enabled ||
		site.Hotlink.Enabled || site.UploadGuard.Enabled || site.SecurityHeaders.Enabled || site.HealthCheck.Enabled ||
		site.CRSOverride.Enabled || site.Geo.Enabled || site.BotChallenge.Enabled || site.VibeGuard.Enabled || site.Traps.Active() {
		return nil, errors.New("四层透传不能同时配置 HTTP 站点、证书或应用防护")
	}
	if cfg.MaxSessions < 0 || cfg.MaxSessions > 65536 || cfg.IdleTimeoutSec < 0 || cfg.IdleTimeoutSec > 86400 ||
		cfg.ConnectTimeoutSec < 0 || cfg.ConnectTimeoutSec > 300 || cfg.LimitRateKB < 0 || cfg.LimitRateKB > 1<<24 ||
		len(cfg.AllowedCIDRs) > 256 || len(cfg.SNI) > 256 {
		return nil, errors.New("四层连接、超时、带宽或规则数量超限")
	}
	if cfg.MaxSessions == 0 {
		cfg.MaxSessions = 1024
	}
	if cfg.IdleTimeoutSec == 0 {
		cfg.IdleTimeoutSec = 300
		if cfg.Protocol == "udp" {
			cfg.IdleTimeoutSec = 30
		}
	}
	if cfg.ConnectTimeoutSec == 0 {
		cfg.ConnectTimeoutSec = 5
	}
	r := &streamRule{siteID: site.ID, cfg: cfg, sni: make(map[string]string), clients: make(map[netip.AddrPort]chan []byte)}
	validate := func(addr string) bool {
		if !validEndpoint(addr) {
			return false
		}
		host, port, _ := net.SplitHostPort(addr)
		n, _ := strconv.Atoi(port)
		ip := net.ParseIP(host)
		return n != site.ListenPort || !(strings.EqualFold(host, "localhost") || ip.IsLoopback() || ip.IsUnspecified() || ip != nil && ip.Equal(net.ParseIP(site.BindAddresses()[0])))
	}
	if (cfg.Target != "" || len(cfg.SNI) == 0) && !validate(cfg.Target) {
		return nil, errors.New("四层目标需要固定的主机:端口，不能指向当前监听端口")
	}
	for _, entry := range cfg.SNI {
		name := strings.ToLower(strings.TrimSuffix(entry.Name, "."))
		if cfg.Protocol != "tcp" || name == "" || len(name) > 253 || strings.ContainsAny(strings.TrimPrefix(name, "*."), "* /@?#:\\\r\n\x00") ||
			r.sni[name] != "" || !validate(entry.Target) {
			return nil, fmt.Errorf("无效或重复的 TCP SNI 规则 %q", entry.Name)
		}
		r.sni[name] = entry.Target
	}
	for _, raw := range cfg.AllowedCIDRs {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			ip, e := netip.ParseAddr(raw)
			if e != nil || ip.Zone() != "" {
				return nil, fmt.Errorf("无效的四层来源地址 %q", raw)
			}
			prefix = netip.PrefixFrom(ip, ip.BitLen())
		}
		r.allow = append(r.allow, prefix)
	}
	return r, nil
}

func (r *streamRule) permits(ip netip.Addr) bool {
	if len(r.allow) == 0 {
		return true
	}
	for _, cidr := range r.allow {
		if cidr.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

func (r *streamRule) reserve() bool {
	if r.active.Add(1) > int64(r.cfg.MaxSessions) {
		r.active.Add(-1)
		r.denied.Add(1)
		return false
	}
	r.accepted.Add(1)
	return true
}

func (s *streamSocket) close() {
	if r := s.rule.Load(); r != nil {
		r.cancel()
	}
	if s.tcp != nil {
		s.tcp.Close()
	}
	if s.udp != nil {
		s.udp.Close()
	}
	s.wg.Wait()
}

// New sockets are bound before the SQLite transaction, but workers do not
// start until the transaction succeeds. Unchanged rules retain sessions.
func (m *Manager) bindStreams(rules map[streamKey]*streamRule) (map[streamKey]*streamSocket, error) {
	pending := make(map[streamKey]*streamSocket)
	for k := range rules {
		if m.streams[k] != nil {
			continue
		}
		network, addr, err := m.socketAddress(k.endpoint, k.protocol)
		s := &streamSocket{}
		if err == nil && k.protocol == "tcp" {
			s.tcp, err = net.Listen(network, addr)
		} else if err == nil {
			var a *net.UDPAddr
			a, err = net.ResolveUDPAddr(network, addr)
			if err == nil {
				s.udp, err = net.ListenUDP(network, a)
			}
		}
		if err != nil {
			for _, sock := range pending {
				sock.close()
			}
			return nil, fmt.Errorf("四层监听失败: %w", err)
		}
		pending[k] = s
	}
	return pending, nil
}

func (m *Manager) commitStreams(next map[streamKey]*streamRule, pending map[streamKey]*streamSocket) {
	if m.streams == nil {
		m.streams = make(map[streamKey]*streamSocket)
	}
	for k, s := range m.streams {
		if next[k] == nil {
			delete(m.streams, k)
			s.close()
		}
	}
	for k, r := range next {
		s := m.streams[k]
		if s == nil {
			s = pending[k]
			m.streams[k] = s
		}
		prev := s.rule.Load()
		if prev != nil && prev.siteID == r.siteID && reflect.DeepEqual(prev.cfg, r.cfg) {
			continue
		}
		r.ctx, r.cancel = context.WithCancel(context.Background())
		s.rule.Store(r)
		if prev != nil {
			prev.cancel()
			continue
		}
		if s.tcp != nil {
			s.wg.Go(func() { m.serveTCP(s) })
		} else {
			s.wg.Go(s.serveUDP)
		}
	}
}

func (m *Manager) serveTCP(s *streamSocket) {
	defer s.stopped.Store(true)
	for {
		raw, err := s.tcp.Accept()
		if err != nil {
			return
		}
		r := s.rule.Load()
		if !r.permits(raw.RemoteAddr().(*net.TCPAddr).AddrPort().Addr()) {
			r.denied.Add(1)
			raw.Close()
			continue
		}
		client := m.connections.admit(raw, m.settings.Load().MaxConnsPerIP)
		if client == nil {
			r.denied.Add(1)
			raw.Close()
			continue
		}
		if !r.reserve() {
			client.Close()
			continue
		}
		s.wg.Go(func() {
			defer r.active.Add(-1)
			defer client.Close()
			r.handleTCP(client, raw.(*net.TCPConn))
		})
	}
}

type helloPeek struct {
	net.Conn
	input io.Reader
}

func (c helloPeek) Read(b []byte) (int, error)  { return c.input.Read(b) }
func (c helloPeek) Write(b []byte) (int, error) { return len(b), nil }

// Let crypto/tls decode the ClientHello, then stop before certificate
// selection. All bytes read (including read-ahead) are replayed verbatim.
// Writes by the temporary parser never reach the peer.
func (r *streamRule) peekTarget(client net.Conn) (string, []byte) {
	var captured bytes.Buffer
	var name string
	var parsed bool
	peek := helloPeek{client, io.TeeReader(io.LimitReader(client, 128<<10), &captured)}
	client.SetReadDeadline(time.Now().Add(time.Duration(r.cfg.ConnectTimeoutSec) * time.Second))
	server := tls.Server(peek, &tls.Config{GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
		name, parsed = strings.ToLower(strings.TrimSuffix(info.ServerName, ".")), true
		return nil, errors.New("passthrough")
	}})
	_ = server.HandshakeContext(r.ctx)
	if !parsed {
		return "", nil
	}
	if addr := r.sni[name]; addr != "" {
		return addr, captured.Bytes()
	}
	for {
		_, suffix, ok := strings.Cut(name, ".")
		if !ok {
			break
		}
		if addr := r.sni["*."+suffix]; addr != "" {
			return addr, captured.Bytes()
		}
		name = suffix
	}
	return r.cfg.Target, captured.Bytes()
}

func (r *streamRule) dial(target string) (net.Conn, error) {
	d := net.Dialer{Timeout: time.Duration(r.cfg.ConnectTimeoutSec) * time.Second}
	return d.DialContext(r.ctx, r.cfg.Protocol, target)
}

func (r *streamRule) handleTCP(client net.Conn, raw *net.TCPConn) {
	ctx, cancel := context.WithCancel(r.ctx)
	defer cancel()
	cancelClient := context.AfterFunc(ctx, func() { client.Close() })
	defer cancelClient()
	target := r.cfg.Target
	var prefix []byte
	if len(r.sni) > 0 {
		target, prefix = r.peekTarget(client)
	}
	if target == "" {
		r.denied.Add(1)
		return
	}
	up, err := r.dial(target)
	if err != nil {
		r.denied.Add(1)
		return
	}
	defer up.Close()
	cancelUp := context.AfterFunc(ctx, func() { up.Close() })
	defer cancelUp()
	idle := time.Duration(r.cfg.IdleTimeoutSec) * time.Second
	touch := func() {
		until := time.Now().Add(idle)
		client.SetDeadline(until)
		up.SetDeadline(until)
	}
	touch()
	copyBytes := func(dst net.Conn, src io.Reader, counter *atomic.Int64) {
		sizeLimit := 32 << 10
		if r.cfg.LimitRateKB > 0 {
			// Keep each write below one eighth of a second of bandwidth,
			// including when idle_timeout is only one second.
			sizeLimit = min(sizeLimit, r.cfg.LimitRateKB*128)
		}
		buf := make([]byte, sizeLimit)
		pace := new(pacer)
		for {
			size, err := src.Read(buf)
			if size > 0 {
				if pace.wait(ctx, size, r.cfg.LimitRateKB) != nil {
					return
				}
				touch()
				n, e := dst.Write(buf[:size])
				counter.Add(int64(n))
				if e != nil || n < size {
					cancel()
					return
				}
			}
			if err != nil {
				// Preserve TCP half-close so a peer can answer after EOF.
				// A transport failure must interrupt both blocking reads.
				if !errors.Is(err, io.EOF) {
					cancel()
				}
				return
			}
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyBytes(up, io.MultiReader(bytes.NewReader(prefix), client), &r.up)
		up.(*net.TCPConn).CloseWrite()
	}()
	copyBytes(client, up, &r.down)
	raw.CloseWrite()
	<-done
}

func (s *streamSocket) serveUDP() {
	defer s.stopped.Store(true)
	buf := make([]byte, 65535)
	for {
		n, peer, err := s.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		r := s.rule.Load()
		if !r.permits(peer.Addr()) {
			r.denied.Add(1)
			continue
		}
		r.mu.Lock()
		queue := r.clients[peer]
		if queue == nil {
			if !r.reserve() {
				r.mu.Unlock()
				continue
			}
			queue = make(chan []byte, 8)
			r.clients[peer] = queue
			s.wg.Go(func() { r.udpSession(s.udp, peer, queue) })
		}
		// Bound queued payloads across all peers. Admission and removal
		// are serialized so a retired session cannot strand an allocation.
		if len(queue) == cap(queue) || r.queued.Load()+int64(n) > 16<<20 {
			r.denied.Add(1)
		} else {
			r.queued.Add(int64(n))
			queue <- bytes.Clone(buf[:n])
		}
		r.mu.Unlock()
	}
}

func (r *streamRule) udpSession(sock *net.UDPConn, peer netip.AddrPort, queue chan []byte) {
	defer func() {
		r.mu.Lock()
		delete(r.clients, peer)
		for len(queue) > 0 {
			r.queued.Add(-int64(len(<-queue)))
		}
		r.mu.Unlock()
		r.active.Add(-1)
	}()
	conn, err := r.dial(r.cfg.Target)
	if err != nil {
		r.denied.Add(1)
		return
	}
	ctx, cancel := context.WithCancel(r.ctx)
	idle := time.Duration(r.cfg.IdleTimeoutSec) * time.Second
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cancel()
		buf := make([]byte, 65535)
		pace := new(pacer)
		for {
			conn.SetReadDeadline(time.Now().Add(idle))
			n, err := conn.Read(buf)
			if err != nil || pace.wait(ctx, n, r.cfg.LimitRateKB) != nil {
				return
			}
			if _, err = sock.WriteToUDPAddrPort(buf[:n], peer); err != nil {
				return
			}
			r.down.Add(int64(n))
		}
	}()
	defer func() { cancel(); conn.Close(); <-done }()
	pace := new(pacer)
	for {
		select {
		case <-ctx.Done():
			return
		case p := <-queue:
			r.queued.Add(-int64(len(p)))
			if pace.wait(ctx, len(p), r.cfg.LimitRateKB) != nil {
				return
			}
			conn.SetDeadline(time.Now().Add(idle))
			if _, err := conn.Write(p); err != nil {
				return
			}
			r.up.Add(int64(len(p)))
		}
	}
}
