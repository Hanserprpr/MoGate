package proxy

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"strings"

	"mogate/internal/model"
)

func uploadVerdict(status int, id, msg string) model.Verdict {
	return model.Verdict{Engine: "upload", AttackType: "MaliciousUpload", Action: "block", StatusCode: status, RuleID: id, RuleMsg: msg}
}

// A known Content-Length is enforced by net/http. For multipart and chunked
// requests, verify the entire upload before the origin sees any bytes. Spill
// larger bodies to a private temporary file rather than allocating max_body_mb
// per connection. Keep the exact bytes replayable for later policy stages.
func inspectUpload(cfg model.UploadGuardConfig, r *http.Request) (model.Verdict, func()) {
	limit := int64(cfg.MaxBodyMB) << 20
	tooLarge := func(read int64) model.Verdict {
		return uploadVerdict(http.StatusRequestEntityTooLarge, "upload-size", model.BodyLimitMessage("上传防护请求体总量超限", r.ContentLength, read, limit))
	}
	if r.ContentLength > limit {
		return tooLarge(0), nil
	}
	if r.Body == nil || r.Body == http.NoBody {
		return model.Verdict{}, nil
	}
	contentType := r.Header.Get("Content-Type")
	isForm := strings.HasPrefix(strings.ToLower(strings.TrimSpace(contentType)), "multipart/form-data")
	if !isForm && r.ContentLength >= 0 {
		return model.Verdict{}, nil
	}
	bad := uploadVerdict(http.StatusForbidden, "upload-invalid", "无法校验上传文件")
	var boundary string
	if isForm {
		media, params, err := mime.ParseMediaType(contentType)
		if err != nil || media != "multipart/form-data" || params["boundary"] == "" {
			return bad, nil
		}
		boundary = params["boundary"]
	}
	const memLimit = 256 << 10
	src := io.LimitReader(r.Body, limit+1)
	head, err := io.ReadAll(io.LimitReader(src, memLimit+1))
	if err != nil {
		return bad, nil
	}
	var body io.ReaderAt = bytes.NewReader(head)
	size := int64(len(head))
	var cleanup func()
	if size > memLimit {
		f, err := os.CreateTemp("", "mogate-upload-*")
		if err != nil {
			return bad, nil
		}
		cleanup = func() { f.Close(); os.Remove(f.Name()) }
		size, err = io.Copy(f, io.MultiReader(bytes.NewReader(head), src))
		if err != nil {
			return bad, cleanup
		}
		body = f
	}
	// In observe mode the proxy must also forward an oversized tail.
	r.Body = replay{io.MultiReader(io.NewSectionReader(body, 0, size), r.Body), r.Body}
	if size > limit {
		return tooLarge(size), cleanup
	}
	if !isForm {
		return model.Verdict{}, cleanup
	}
	reader := multipart.NewReader(io.NewSectionReader(body, 0, size), boundary)
	for {
		part, err := reader.NextRawPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return bad, cleanup
		}
		_, params, err := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
		if err != nil {
			return bad, cleanup
		}
		name := params["filename"]
		if name == "" {
			continue
		}
		name = strings.TrimRight(name, ". ")
		if extensionMatches(name, cfg.BlockedExtensions) || (len(cfg.AllowedExtensions) > 0 && !extensionMatches(name, cfg.AllowedExtensions)) {
			return uploadVerdict(http.StatusForbidden, "upload-extension", "禁止上传该文件类型"), cleanup
		}
	}
	return model.Verdict{}, cleanup
}
