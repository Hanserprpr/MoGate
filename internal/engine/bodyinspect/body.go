// Package bodyinspect shares bounded upload capture and replay across HTTP detectors.
package bodyinspect

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"sync/atomic"
)

const maxBody = 1 << 20

type Buffer struct{ reserved int64 }

// Buffered returns the untouched snapshot, never a partial replay.
func Buffered(r *http.Request) []byte {
	if b, ok := r.Body.(interface{ BufferedBody() []byte }); ok {
		return b.BufferedBody()
	}
	return nil
}

type replay struct {
	data []byte
	io.Reader
	io.Closer
}

func (b *replay) BufferedBody() []byte { return b.data }

func (b *replay) Read(p []byte) (int, error) { b.data = nil; return b.Reader.Read(p) }

type readFailure struct{ err error }

func (e readFailure) Read([]byte) (int, error) { return 0, e.err }

func IsMultipart(contentType string) bool {
	media, params, err := mime.ParseMediaType(contentType)
	return err == nil && media == "multipart/form-data" && params["boundary"] != ""
}

// Limit concurrent large inspections across sites and reloads. Small requests
// use the original path. The reservation covers both URI passes.
const Budget = 64 << 20

var inspecting atomic.Int64
var ErrBusy = errors.New("large request inspection busy")

func reserve(size int64) bool {
	for {
		used := inspecting.Load()
		if used+size > Budget {
			return false
		}
		if inspecting.CompareAndSwap(used, used+size) {
			return true
		}
	}
}

type budgetKey struct{}

// TrackReplay keeps the large-body reservation through downstream processing.
// The handler owns cleanup even if a later stage replaces the replay reader,
// responds locally or leaves the body unread.
func TrackReplay(r *http.Request) (*http.Request, func()) {
	var held int64
	ctx := context.WithValue(r.Context(), budgetKey{}, &held)
	return r.WithContext(ctx), func() {
		if held != 0 {
			inspecting.Add(-held)
			held = 0
		}
	}
}

func (b *Buffer) Finish(r *http.Request) {
	if b.reserved == 0 {
		return
	}
	if held, ok := r.Context().Value(budgetKey{}).(*int64); ok {
		*held += b.reserved
	} else {
		inspecting.Add(-b.reserved)
	}
}

func (b *Buffer) Capture(r *http.Request, limit int) ([]byte, error) {
	src := r.Body
	data, err := io.ReadAll(io.LimitReader(src, int64(min(maxBody, limit))+1))
	if err == nil && len(data) > maxBody && limit > maxBody {
		// Reserve only after receiving more than the default limit. For chunked
		// requests the declared size is unknown, so charge the configured maximum.
		size := int64(limit)
		if r.ContentLength > maxBody && r.ContentLength <= size {
			size = r.ContentLength
		}
		if !reserve(size) {
			r.Body = &replay{nil, io.MultiReader(bytes.NewReader(data), src), src}
			return nil, ErrBusy
		}
		b.reserved = size
		// Grow only as bytes arrive. A short chunked request must not allocate
		// the full configured ceiling. Keep a single extra byte to detect overflow.
		for len(data) < int(size)+1 {
			if len(data) == cap(data) {
				grown := make([]byte, len(data), min(2*cap(data), int(size)+1))
				copy(grown, data)
				data = grown
			}
			n, readErr := src.Read(data[len(data):min(cap(data), int(size)+1)])
			data = data[:len(data)+n]
			if readErr != nil {
				if readErr != io.EOF {
					err = readErr
				}
				break
			}
		}
		if err == nil && int64(len(data)) > size && size < int64(limit) {
			// A reader that contradicts Content-Length must never grow past its reservation.
			r.Body = &replay{nil, io.MultiReader(bytes.NewReader(data), src), src}
			return nil, io.ErrUnexpectedEOF
		}
	}
	var tail io.Reader = src
	if err != nil {
		tail = readFailure{err}
	}
	// Keep the original closer and any unread suffix, including in observe mode.
	snapshot := data
	if err != nil || len(data) > limit {
		snapshot = nil
	}
	r.Body = &replay{snapshot, io.MultiReader(bytes.NewReader(data), tail), src}
	return data, err
}

// Coraza 3.9 parses SecRequestBodyNoFilesLimit but does not enforce it.
// Only larger multipart uploads need a pass to subtract actual file bytes.
func NonFileBytes(data []byte, contentType string) (int64, bool) {
	media, params, err := mime.ParseMediaType(contentType)
	if err != nil || media != "multipart/form-data" || params["boundary"] == "" {
		return 0, false
	}
	reader := multipart.NewReader(bytes.NewReader(data), params["boundary"])
	nonFile := int64(len(data))
	for {
		part, err := reader.NextRawPart()
		if err == io.EOF {
			return nonFile, true
		}
		if err != nil {
			return 0, false
		}
		if part.FileName() != "" {
			size, err := io.Copy(io.Discard, part)
			if err != nil {
				return 0, false
			}
			nonFile -= size
		}
	}
}
