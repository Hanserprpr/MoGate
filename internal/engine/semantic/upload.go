package semantic

import (
	"net/http"

	"mogate/internal/engine/bodyinspect"
	"mogate/internal/model"
)

// A site may opt into larger multipart files. Keep ordinary bodies bounded,
// count framing and fields separately, and inspect even fields after a file.
func (s *scan) upload(site model.Site, r *http.Request, b *bodyinspect.Buffer) (*http.Request, model.Verdict) {
	c := site.CRSOverride
	if !c.Enabled || c.BodyLimitKiB <= 1024 || c.BodyLimitKiB > 65536 || r.Body == nil || r.Body == http.NoBody ||
		inspectionLimit(r) > maxBody || !bodyinspect.IsMultipart(r.Header.Get("Content-Type")) {
		return r, model.Verdict{}
	}
	limit := c.BodyLimitKiB << 10
	fields := 128 << 10
	if c.NonFileLimitKiB > 0 && c.NonFileLimitKiB <= c.BodyLimitKiB {
		fields = c.NonFileLimitKiB << 10
	}
	overflow := func(reason string, n, cap int) model.Verdict {
		return s.protocolVerdict("sem-body-limit", model.BodyLimitMessage(reason, r.ContentLength, int64(n), int64(cap)), http.StatusRequestEntityTooLarge)
	}
	if r.ContentLength > int64(limit) {
		return r, overflow("语义引擎请求体总量超限", 0, limit)
	}
	data := bodyinspect.Buffered(r)
	if data == nil {
		if site.Engines.Coraza {
			return r, model.Verdict{}
		}
		var err error
		data, err = b.Capture(r, limit)
		if err == bodyinspect.ErrBusy {
			return r, s.protocolVerdict("inspection-capacity", "Large request inspection busy", http.StatusServiceUnavailable)
		}
		if err != nil {
			return r, s.protocolVerdict("sem-body-malformed", "Unreadable multipart upload", http.StatusBadRequest)
		}
	}
	if len(data) > limit {
		return r, overflow("语义引擎请求体总量超限", len(data), limit)
	}
	if len(data) > fields {
		n, ok := bodyinspect.NonFileBytes(data, r.Header.Get("Content-Type"))
		if !ok {
			return r, s.protocolVerdict("sem-body-malformed", "Malformed multipart upload", http.StatusBadRequest)
		}
		if n > int64(fields) {
			return r, s.protocolVerdict("sem-body-limit", "非文件部分超限 · 实测 "+model.BodyBytes(n)+"，上限 "+model.BodyBytes(int64(fields)), http.StatusRequestEntityTooLarge)
		}
	}
	// Use a private reader. The caller retains the original replay and closer.
	view := r.WithContext(r.Context())
	view.Body = &replay{ReadCloser: http.NoBody, data: data, uploadLimit: limit}
	return view, model.Verdict{}
}
