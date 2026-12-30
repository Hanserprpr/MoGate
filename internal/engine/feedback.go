package engine

import (
	"log"
	"sync"
	"sync/atomic"

	"mogate/internal/engine/crowdsec"
	"mogate/internal/model"
)

type feedbackItem struct {
	path  string
	event model.AttackEvent
}

type feedbackWriter struct {
	mu    sync.RWMutex
	queue chan feedbackItem
	done  chan struct{}
	lost  atomic.Uint64
}

func (f *feedbackWriter) start(b *crowdsec.Bouncer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.queue != nil {
		return
	}
	f.queue = make(chan feedbackItem, 1024)
	f.done = make(chan struct{})
	go func(ch <-chan feedbackItem, done chan struct{}) {
		defer close(done)
		for item := range ch {
			if err := b.WriteFeedback(item.path, item.event); err != nil {
				if n := f.lost.Add(1); n == 1 || n%1000 == 0 {
					log.Printf("CrowdSec feedback write failed (%d lost): %v", n, err)
				}
			}
		}
	}(f.queue, f.done)
}

func (f *feedbackWriter) close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.queue != nil {
		close(f.queue)
		<-f.done
		f.queue = nil
	}
}

// Feedback never waits for disk. Retain only the fields used by CrowdSec,
// and bind each item to the destination configured when it was published.
func (p *Pipeline) Feedback(e model.AttackEvent) {
	path := p.current.Load().feedbackPath
	if p.managed.Load() || path == "" || (e.Engine != "coraza" && e.Engine != "cc" && e.Engine != "openappsec") {
		return
	}
	item := feedbackItem{path, model.AttackEvent{
		ID: e.ID, Timestamp: e.Timestamp, SiteID: e.SiteID, ClientIP: e.ClientIP,
		Engine: e.Engine, AttackType: e.AttackType, RuleID: e.RuleID, Action: e.Action,
	}}
	f := &p.feedback
	f.mu.RLock()
	defer f.mu.RUnlock()
	select {
	case f.queue <- item:
	default:
		f.lost.Add(1)
	}
}

func (p *Pipeline) FeedbackLost() uint64 { return p.feedback.lost.Load() }
