package openappsec

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"mogate/internal/model"
)

// Start and Reload establish the starting offsets before returning. Skip
// historical alerts on startup, but consume newly created files from byte 0.
func (a *Adapter) Start(ctx context.Context, publish func(model.AttackEvent)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stopLocked()
	a.ctx, a.publish = ctx, publish
	a.startLocked()
}

func (a *Adapter) Reload(cfg model.OpenAppSecConfig) {
	cfg.AgentToken = "" // Only the external agent needs this credential.
	a.mu.Lock()
	defer a.mu.Unlock()
	if old := a.config.Load(); old != nil && old.Enabled == cfg.Enabled && old.LogIngestPath == cfg.LogIngestPath {
		a.config.Store(&cfg) // threshold/mode changes preserve offsets
		return
	}
	a.stopLocked()
	a.config.Store(&cfg)
	a.startLocked()
}

func (a *Adapter) Close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stopLocked()
	a.ctx, a.publish = nil, nil
}

func (a *Adapter) stopLocked() {
	if a.cancel != nil {
		a.cancel()
		<-a.done
		a.cancel = nil
	}
}

func (a *Adapter) startLocked() {
	cfg := a.config.Load()
	if a.ctx == nil || a.ctx.Err() != nil || a.publish == nil || cfg == nil || !cfg.Enabled || cfg.LogIngestPath == "" {
		return
	}
	ctx, cancel := context.WithCancel(a.ctx)
	a.cancel, a.done = cancel, make(chan struct{})
	t := tailer{adapter: a, path: cfg.LogIngestPath}
	t.poll(ctx, true)
	go func() {
		defer close(a.done)
		defer a.active.Store(false)
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				t.poll(ctx, false)
			}
		}
	}()
}

type tailer struct {
	adapter *Adapter
	path    string
	files   []*cursor
	buf     [32 << 10]byte
}

type cursor struct {
	file       os.FileInfo
	offset     int64
	pending    []byte
	discard    bool
	checkpoint []byte
}

func (t *tailer) poll(ctx context.Context, initial bool) {
	paths := []string{t.path}
	// Agent instances write one numbered file per HTTP handler process.
	if strings.HasSuffix(t.path, "*") {
		paths, _ = filepath.Glob(t.path)
	}
	var next []*cursor
	for _, path := range paths {
		if len(next) >= 16 || ctx.Err() != nil {
			break
		}
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		info, err = f.Stat()
		if err == nil && info.Mode().IsRegular() {
			c := findCursor(t.files, info)
			if findCursor(next, info) == nil {
				if c == nil {
					c = &cursor{file: info}
					if initial {
						c.offset = info.Size()
						c.checkpoint = readCheckpoint(f, c.offset)
					}
				}
				t.read(ctx, f, c, info.Size())
				next = append(next, c)
			}
		}
		f.Close()
	}
	t.files = next
	t.adapter.active.Store(len(next) > 0)
}

// Follow the inode across renames, including rotations within a numbered glob.
func findCursor(files []*cursor, info os.FileInfo) *cursor {
	for _, c := range files {
		if os.SameFile(info, c.file) {
			return c
		}
	}
	return nil
}

func readCheckpoint(f *os.File, offset int64) []byte {
	buf := make([]byte, min(offset, 64))
	if _, err := f.ReadAt(buf, offset-int64(len(buf))); err != nil {
		return nil
	}
	return buf
}

func (t *tailer) read(ctx context.Context, f *os.File, c *cursor, size int64) {
	// A copytruncate rotation can refill past the old offset between ticks.
	if size < c.offset || !bytes.Equal(c.checkpoint, readCheckpoint(f, c.offset)) {
		*c = cursor{file: c.file}
	}
	if size == c.offset {
		return
	}
	// Limit both work per tick and memory retained for an unterminated line.
	r := io.NewSectionReader(f, c.offset, min(size-c.offset, 256<<10))
	for ctx.Err() == nil {
		n, err := r.Read(t.buf[:])
		c.offset += int64(n)
		for chunk := t.buf[:n]; len(chunk) > 0 && ctx.Err() == nil; {
			part, rest, complete := bytes.Cut(chunk, []byte{'\n'})
			chunk = rest
			if len(c.pending)+len(part) > maxAlert {
				c.discard = true
			}
			if !c.discard {
				c.pending = append(c.pending, part...)
			}
			if complete {
				if !c.discard {
					if e, err := normalize(c.pending, t.adapter.config.Load()); err == nil {
						t.adapter.publish(e)
					}
				}
				c.discard = false
				c.pending = c.pending[:0]
			}
		}
		if err != nil {
			break
		}
	}
	c.checkpoint = readCheckpoint(f, c.offset)
}
