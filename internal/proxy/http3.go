package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type h3Listener struct {
	stopped atomic.Bool
	conn    net.PacketConn
	server  *http3.Server
}

func h3AltSvc(port int) string {
	return fmt.Sprintf(`h3=":%d"; ma=86400`, port)
}

func (m *Manager) certificate(v *vhosts, hello *tls.ClientHelloInfo, h3 bool) (*tls.Certificate, error) {
	if v == nil || !v.tlsEnabled {
		return nil, errors.New("TLS listener disabled")
	}
	r := v.match(hello.ServerName)
	if r == nil || h3 && !r.site.HTTP3Enabled {
		return nil, errors.New("unrecognized server name")
	}
	if r.site.AutoTLS {
		if v.byName[hostName(hello.ServerName)] != r {
			return nil, errors.New("unrecognized ACME server name")
		}
		return m.acme.Load().certificate(hello)
	}
	return r.cert, nil
}

// Bind UDP before the SQLite commit. Existing ports resolve certificates and
// per-host HTTP/3 permissions from the latest snapshot on each handshake.
func (m *Manager) bindH3(next routingTable) (map[endpoint]*h3Listener, error) {
	var pending map[endpoint]*h3Listener
	for key, v := range next {
		if !v.h3Enabled || m.http3[key] != nil {
			continue
		}
		network, addr, err := m.socketAddress(key, "udp")
		var conn net.PacketConn
		if err == nil {
			conn, err = net.ListenPacket(network, addr)
		}
		if err != nil {
			for _, h := range pending {
				h.conn.Close()
			}
			return nil, fmt.Errorf("HTTP/3: %w", err)
		}
		if pending == nil {
			pending = make(map[endpoint]*h3Listener)
		}
		pending[key] = &h3Listener{conn: conn, server: &http3.Server{
			Handler:        http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { m.serve(key, w, r) }),
			MaxHeaderBytes: 64 << 10, IdleTimeout: time.Minute,
			ConnContext: func(ctx context.Context, _ *quic.Conn) context.Context { return pacedContext(ctx) },
			QUICConfig:  &quic.Config{Allow0RTT: false},
			TLSConfig:   m.tlsConfig(func() *vhosts { return (*m.routes.Load())[key] }, true, nil),
		}}
	}
	return pending, nil
}

func (m *Manager) commitH3(next routingTable, pending map[endpoint]*h3Listener) {
	for key, h := range m.http3 {
		if v := next[key]; v == nil || !v.h3Enabled {
			delete(m.http3, key)
			h.server.Close()
			h.conn.Close()
		}
	}
	for key, h := range pending {
		if m.http3 == nil {
			m.http3 = make(map[endpoint]*h3Listener)
		}
		m.http3[key] = h
		go func() {
			defer h.stopped.Store(true)
			if err := h.server.Serve(h.conn); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				log.Printf("HTTP/3 listener %s stopped: %v", key, err)
			}
		}()
	}
	if len(m.http3) == 0 {
		m.http3 = nil
	}
}
