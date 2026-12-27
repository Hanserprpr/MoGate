package proxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"
)

// Called under Manager.mu only after a successful configuration commit.
func (m *Manager) syncProbes(active map[*upstreamPool]bool) {
	for p, cancel := range m.monitors {
		if !active[p] {
			cancel()
			delete(m.monitors, p)
		}
	}
	for p := range active {
		if m.monitors[p] != nil {
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		m.monitors[p] = cancel
		for i := range p.all.nodes {
			m.probes.Go(func() { m.monitor(ctx, p, i) })
		}
	}
}

func (m *Manager) monitor(ctx context.Context, p *upstreamPool, i int) {
	ticker := time.NewTicker(time.Duration(p.check.IntervalSec) * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case m.probeSlots <- struct{}{}:
		}
		start := time.Now()
		err := m.probe(ctx, p.all.nodes[i].probe, time.Duration(p.check.TimeoutSec)*time.Second)
		latency := float64(time.Since(start)) / float64(time.Millisecond)
		<-m.probeSlots
		if ctx.Err() != nil {
			return
		}
		failure := ""
		if err != nil {
			failure = err.Error()
		}
		p.update(i, latency, failure)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (m *Manager) probe(parent context.Context, rawURL string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Via", via)
	// A redirect is a response from the configured origin; never follow it
	// to another host. Bound reads while retaining keep-alive for small bodies.
	var tr http.RoundTripper = m.transport
	if m.echo != nil {
		tr = echoTransport{m.echo, tr}
	}
	res, err := tr.RoundTrip(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 400 {
		return errors.New(res.Status)
	}
	_, err = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	return err
}
