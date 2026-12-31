package coraza

import (
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"mogate/internal/engine/bodyinspect"
	"mogate/internal/model"
)

func bodySite(total, fields int) model.Site {
	s := site
	s.CRSOverride = model.CRSOverride{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5, BodyLimitKiB: total, NonFileLimitKiB: fields}
	return s
}

func bodyJSON(data string, chunked bool) *http.Request {
	r := httptest.NewRequest("POST", "/submit", strings.NewReader(data))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", "Browser")
	r.Header.Set("Accept", "*/*")
	if chunked {
		r.ContentLength = -1
		r.TransferEncoding = []string{"chunked"}
	} else {
		r.Header.Set("Content-Length", strconv.Itoa(len(data)))
	}
	return r
}

func TestSiteBodyLimits(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	large := bodySite(2048, 2048)
	disabled := large
	disabled.CRSOverride.Enabled = false
	for _, tt := range []struct {
		name         string
		s            model.Site
		size, status int
		chunked      bool
	}{
		{"default", site, maxNonFile + 1, 413, false},
		{"custom", large, maxNonFile + 1, 0, false},
		{"total-only", bodySite(2048, 0), maxNonFile + 1, 413, true},
		{"disabled", disabled, maxNonFile + 1, 413, true},
		{"small", bodySite(16, 0), 16 << 10, 0, false},
		{"field-limit", bodySite(2048, 256), 256<<10 + 1, 413, true},
		{"non-file-only-exact", bodySite(0, 1024), 1 << 20, 0, false},
		{"exact", large, 2 << 20, 0, false},
		{"chunked-exact", large, 2 << 20, 0, true},
		{"overflow", large, 2<<20 + 1, 413, false},
		{"chunked-overflow", large, 2<<20 + 2, 413, true},
		{"default-again", site, maxNonFile + 1, 413, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			payload := strings.Repeat(" ", tt.size-2) + "{}"
			r := bodyJSON(payload, tt.chunked)
			v := a.Detect(tt.s, r, client, nil)
			if v.StatusCode != tt.status || (tt.status == 0 && v.Action != "") {
				t.Fatalf("unexpected verdict %+v", v)
			}
			if tt.status == 413 {
				evidence := "Content-Length 声明 " + strconv.Itoa(tt.size) + " 字节"
				if tt.chunked {
					limit := maxNonFile
					if tt.s.CRSOverride.Enabled && tt.s.CRSOverride.NonFileLimitKiB > 0 {
						limit = tt.s.CRSOverride.NonFileLimitKiB << 10
					}
					evidence = "已读取至少 " + strconv.Itoa(limit+1) + " 字节"
				}
				if v.RuleID != "request-body" || !strings.Contains(v.RuleMsg, evidence) {
					t.Fatalf("incorrect overflow evidence: %s", v.RuleMsg)
				}
			}
			got, err := io.ReadAll(r.Body)
			if err != nil || string(got) != payload {
				t.Fatalf("incorrect replay length %d: %v", len(got), err)
			}
		})
	}
	// A syntactically incomplete JSON object after the legacy cutoff must still be inspected.
	r := bodyJSON(strings.Repeat(" ", maxBody+20)+`{"value":`, true)
	if v := a.Detect(large, r, client, nil); v.Action != "block" || v.StatusCode != 400 {
		t.Fatalf("missing full JSON inspection: %+v", v)
	}
}

func TestSiteMultipartLimits(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	var content strings.Builder
	w := multipart.NewWriter(&content)
	file, err := w.CreateFormFile("upload", "sample.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(file, strings.Repeat("a", 64<<10)); err != nil {
		t.Fatal(err)
	}
	if err = w.WriteField("description", strings.Repeat("b", 1500)); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ total, fields, status int }{{128, 4, 0}, {128, 1, 413}, {64, 4, 413}} {
		r := bodyJSON(content.String(), true)
		r.Header.Set("Content-Type", w.FormDataContentType())
		v := a.Detect(bodySite(tc.total, tc.fields), r, client, nil)
		if v.StatusCode != tc.status {
			t.Fatalf("%+v: %+v", tc, v)
		}
		if tc.fields == 1 {
			for _, want := range []string{"非文件部分超限", "实测非文件部分 " + strconv.Itoa(content.Len()-(64<<10)) + " 字节", "请求体实测 " + strconv.Itoa(content.Len()) + " 字节", "总量上限 128 KiB", "非文件上限 1 KiB"} {
				if !strings.Contains(v.RuleMsg, want) || strings.Contains(v.RuleMsg, "sample.txt") {
					t.Fatalf("multipart size diagnostic: %s", v.RuleMsg)
				}
			}
		}
		if tc.total == 64 && !strings.Contains(v.RuleMsg, "请求体总量超限 · 已读取至少 65537 字节") {
			t.Fatal(v.RuleMsg)
		}
	}
	r := bodyJSON(content.String(), false)
	r.Header.Set("Content-Type", "multipart/form-data; boundary=wrong")
	v := a.Detect(bodySite(128, 1), r, client, nil)
	if v.StatusCode != 413 || !strings.Contains(v.RuleMsg, "multipart 解析失败") || strings.Contains(v.RuleMsg, "非文件部分超限") {
		t.Fatalf("failed parsing is not proof of overflow: %+v", v)
	}
}

func TestMultipartDefaultBodyThreshold(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	var content strings.Builder
	w := multipart.NewWriter(&content)
	file, err := w.CreateFormFile("upload", "sample.txt")
	if err != nil {
		t.Fatal(err)
	}
	tail := "\r\n--" + w.Boundary() + "--\r\n"
	if _, err = io.WriteString(file, strings.Repeat("a", maxBody-content.Len()-len(tail))); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil || content.Len() != maxBody {
		t.Fatalf("multipart length %d: %v", content.Len(), err)
	}
	r := bodyJSON(content.String(), false)
	r.Header.Set("Content-Type", w.FormDataContentType())
	v := a.Detect(site, r, client, nil)
	if v.StatusCode != 413 || !strings.Contains(v.RuleMsg, "达到默认拒绝阈值 · 请求体实测 1 MiB") {
		t.Fatal(v)
	}
	if v := a.Detect(bodySite(1024, 128), r, client, nil); v.Action != "" {
		t.Fatalf("explicit inclusive limit: %+v", v)
	}
}

func TestSiteBodyLimitValidationAndReload(t *testing.T) {
	var a Adapter
	s := bodySite(65536, 65536)
	s.Enabled = true
	if err := a.Reload(config, nil, s); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []model.Site{bodySite(-1, 0), bodySite(65537, 0), bodySite(0, -1), bodySite(0, 1025), bodySite(1, 2)} {
		if err := a.Reload(config, nil, bad); err == nil {
			t.Fatalf("accepted %+v", bad.CRSOverride)
		}
	}
	r := bodyJSON("{}", false)
	r.ContentLength = (64 << 20) + 1
	if v := a.Detect(s, r, client, nil); v.StatusCode != 413 {
		t.Fatalf("oversized request: %+v", v)
	}
	if v := a.Detect(s, bodyJSON(strings.Repeat(" ", maxNonFile)+"{}", false), client, nil); v.Action != "" {
		t.Fatal(v)
	}
}

func TestLargeBodyBudget(t *testing.T) {
	var a Adapter
	load(t, &a, config)
	data := strings.Repeat(" ", maxBody) + "{}"
	var held bodyinspect.Buffer
	first := bodyJSON(data, true)
	if _, err := held.Capture(first, bodyinspect.Budget); err != nil {
		t.Fatal(err)
	}
	defer held.Finish(first)
	r := bodyJSON(data, true)
	if v := a.Detect(bodySite(2048, 2048), r, client, nil); v.StatusCode != 503 {
		t.Fatal(v)
	}
	if got, err := io.ReadAll(r.Body); err != nil || string(got) != data {
		t.Fatal("lost replay on overload")
	}
	if v := a.Detect(site, bodyJSON("{}", false), client, nil); v.Action != "" {
		t.Fatal(v)
	}
}

// Run separately when validating the maximum supported size on a deployment target.
func TestBodyLimit64MiB(t *testing.T) {
	if os.Getenv("MOGATE_LARGE_BODY_TEST") != "1" {
		t.Skip("set MOGATE_LARGE_BODY_TEST=1 to exercise a full 64 MiB JSON transaction")
	}
	var a Adapter
	load(t, &a, config)
	s := bodySite(65536, 65536)
	const limit = 64 << 20
	for _, extra := range []int{0, 1} {
		r := bodyJSON("{}", false)
		r.Body = io.NopCloser(io.MultiReader(io.LimitReader(spaceReader{}, limit-2+int64(extra)), strings.NewReader("{}")))
		r.ContentLength = limit + int64(extra)
		r.Header.Set("Content-Length", strconv.FormatInt(r.ContentLength, 10))
		v := a.Detect(s, r, client, nil)
		if (extra == 0 && v.Action != "") || (extra != 0 && v.StatusCode != 413) {
			t.Fatalf("size %d: %+v", r.ContentLength, v)
		}
		if n, err := io.Copy(io.Discard, r.Body); err != nil || n != r.ContentLength {
			t.Fatalf("replayed %d bytes: %v", n, err)
		}
	}
}

type spaceReader struct{}

func (spaceReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	return len(p), nil
}
