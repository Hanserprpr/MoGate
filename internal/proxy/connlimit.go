package proxy

import (
	"net"
	"net/netip"
	"sync"
)

// Count the actual TCP peer across all proxy ports. HTTP headers are not
// available (or trustworthy) before TLS and the request header deadline.
type connLimiter struct {
	mu     sync.Mutex
	active map[netip.Addr]int
}

type limitedConn struct {
	net.Conn
	limiter *connLimiter
	ip      netip.Addr
	once    sync.Once
}

func (l *connLimiter) admit(c net.Conn, maxConns int) net.Conn {
	ip := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	l.mu.Lock()
	defer l.mu.Unlock()
	if maxConns > 0 && l.active[ip] >= maxConns {
		return nil
	}
	if l.active == nil {
		l.active = make(map[netip.Addr]int)
	}
	// Keep counting during disabled periods so a hot reload can enforce
	// the limit even against connections opened before the change.
	l.active[ip]++
	return &limitedConn{Conn: c, limiter: l, ip: ip}
}

func (c *limitedConn) Close() (err error) {
	c.once.Do(func() {
		err = c.Conn.Close()
		l := c.limiter
		l.mu.Lock()
		l.active[c.ip]--
		if l.active[c.ip] == 0 {
			delete(l.active, c.ip)
		}
		l.mu.Unlock()
	})
	return err
}

// http.Server timeouts must never be mutated while Serve is running.
// Reuse the listening socket for a replacement server, keeping the old
// descriptor untouched until every bind and the settings commit succeed.
func proxySocket(network, addr string, old *listener) (net.Listener, error) {
	if old == nil {
		return net.Listen(network, addr)
	}
	f, err := old.Listener.(*net.TCPListener).File()
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return net.FileListener(f)
}
