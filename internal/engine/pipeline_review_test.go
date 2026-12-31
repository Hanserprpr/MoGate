package engine

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"mogate/internal/engine/bodyinspect"
	"mogate/internal/model"
)

func reviewPipeline(t *testing.T, dual bool) (*Pipeline, model.Site) {
	t.Helper()
	site := model.Site{ID: "workspace", Mode: "protect", Engines: model.Engines{Coraza: true, Semantic: true}, CRSOverride: model.CRSOverride{Enabled: true, ParanoiaLevel: 1, AnomalyThreshold: 5, BodyLimitKiB: 2048}}
	p := New()
	t.Cleanup(p.Close)
	sem := model.DefaultSemanticConfig()
	sem.VerifyCorazaFP = dual
	if err := p.Reload(model.Policy{Sites: []model.Site{site}, Semantic: sem, Coraza: model.CorazaConfig{Enabled: dual, ParanoiaLevel: 1, AnomalyThreshold: 5}}); err != nil {
		t.Fatal(err)
	}
	return p, site
}

func reviewRequest(method, path, ct, body string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = "campus.example"
	r.Header.Set("Accept", "*/*")
	r.Header.Set("User-Agent", "Mozilla/5.0")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Sec-Fetch-Mode", "cors")
	if ct != "" {
		r.Header.Set("Content-Type", ct)
		r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	}
	return r
}

func TestIsolatedReviewPipeline(t *testing.T) {
	// Seeded, synthetic Base64URL output from an offline random-data test.
	const nonce = "8--WwEu5xstKqsS9x6QqsATGEDINyxsJho4CbPVi_EI"
	auth := url.Values{"nonce": {nonce}, "scope": {"openid email profile"}, "client_id": {"research-app"}, "response_type": {"code"}, "redirect_uri": {"https://lab.example.org/callback"}, "code_challenge": {"s6Jvbc9jy6ML9xKosnygKOujxuLhNd2wraLHgoI7Rro"}, "code_challenge_method": {"S256"}}
	release := url.Values{"dir": {"/var/www/lab"}, "commit": {strings.Repeat("1af6", 10)}, "ref": {"stable"}}
	phrase := url.Values{"words": {"Should we watch (on the big screen) our favorite show today"}}
	cookie := base64.StdEncoding.EncodeToString([]byte("A short report on research and education for this semester and the next semester"))
	for _, dual := range []bool{false, true} {
		p, site := reviewPipeline(t, dual)
		inspect := func(target model.Site, q, name, value string) model.Verdict {
			r := reviewRequest("GET", "/records"+q, "", "")
			if name != "" {
				r.Header.Set(name, value)
			}
			v := p.Inspect(target, r, "192.0.2.51")
			if r.RequestURI != "/records"+q || name != "" && r.Header.Get(name) != value {
				t.Error("request modified")
			}
			return v
		}
		for _, tc := range []struct{ q, name, value, rule string }{
			{"?" + release.Encode(), "", "", "930120"},
			{"?" + auth.Encode(), "", "", "942100"},
			{"?" + phrase.Encode(), "", "", "932235"},
			{"?search=" + url.QueryEscape(thaiSearch), "", "", "942100"},
			{"", "Referer", "https://campus.example/form?term=one%20line%0Aanother%20line", "921140"},
			{"", "Cookie", "notes=" + cookie[:64] + "%0A" + cookie[64:], "921140"},
		} {
			if dual {
				raw := site
				raw.Engines.Semantic = false
				if got := inspect(raw, tc.q, tc.name, tc.value); got.RuleID != tc.rule || got.Action != "block" {
					t.Errorf("control %s got %s", tc.rule, got.RuleID)
				}
			}
			if got := inspect(site, tc.q, tc.name, tc.value); got.Action != "" {
				t.Errorf("dual=%v expected review %s got %s", dual, tc.rule, got.RuleID)
			}
			glue := "&"
			if tc.q == "" {
				glue = "?"
			}
			if got := inspect(site, tc.q+glue+"other=1+OR+2%3D2", tc.name, tc.value); got.Action != "block" {
				t.Errorf("lost independent signal %s dual=%v", tc.rule, dual)
			}
		}
		for _, body := range []string{`{"text":"notes"}`, `{"text":"<script>test</script>"}`} {
			r := reviewRequest("POST", "/draft", "application/json", body)
			r.Header.Set("Cookie", "notes="+cookie[:64]+"%0A"+cookie[64:])
			got := p.Inspect(site, r, "192.0.2.56")
			if (got.Action == "block") != strings.Contains(body, "<script>") {
				t.Errorf("dual=%v header with body got %s", dual, got.RuleID)
			}
			if data, err := io.ReadAll(r.Body); err != nil || string(data) != body {
				t.Fatal("header review changed body")
			}
		}
		for _, name := range []string{"Cookie", "Referer", "X-Extra"} {
			if got := inspect(site, "", name, "pref=value%0D%0AX-Other%3A%20text"); got.Action != "block" {
				t.Errorf("header injection %s dual=%v", name, dual)
			}
		}
		if dual {
			for _, q := range []string{"dir=%2Fvar%2Fwww%2Flab", release.Encode() + "&other=ok", strings.Replace(release.Encode(), "dir=", "file=", 1), strings.Replace(release.Encode(), "lab", "lab%2Fconfig.yml", 1), phrase.Encode() + "&words=duplicate", auth.Encode() + "&nonce=second", "nonce=" + nonce} {
				if v := inspect(site, "?"+q, "", ""); v.Action != "block" {
					t.Errorf("ambiguous context cleared: %s", q)
				}
			}
			for _, v := range []string{"pref=plain%0Atext", "pref=word%0Dline", "a=x%0A", "a=" + cookie[:64] + "%0A" + cookie[64:] + "%0Abad:"} {
				if got := inspect(site, "", "Cookie", v); got.Action != "block" {
					t.Errorf("unexplained header cleared")
				}
			}
		}
	}
}

func TestStandaloneAndDualDocuments(t *testing.T) {
	for _, dual := range []bool{false, true} {
		p, site := reviewPipeline(t, dual)
		site.SmartBan = true
		const ip = "192.0.2.77"
		check := func(body string, block bool) {
			t.Helper()
			r := reviewRequest("POST", "/notes/save", "application/json", body)
			got := p.Inspect(site, r, ip)
			data, err := io.ReadAll(r.Body)
			if err != nil || string(data) != body {
				t.Fatal("lost replay")
			}
			if (got.Action == "block") != block || got.Engine == "smartban" {
				t.Errorf("dual=%v expected block=%v got %s/%s", dual, block, got.Engine, got.RuleID)
			}
		}
		for range 7 {
			check(`{"parts":[{"kind":"math","body":"证明：$(a_3)+(b_4)=z$，可得 $(z-1)^2$。"}]}`, false)
		}
		check(`{"folders":{"/data/个人开发/计划":{"count":1,"title":"春季","empty":{}}},"page":1}`, false)
		check(`{"folder":{"/data/पाठ/计划":"资料"}}`, false)
		check(`{"files":["int maximum(int a,int b){ if(a>b) return a; return b; }"]}`, false)
		check(`{"formula":"$(u+v)$","other":"$(customTask)"}`, true)
		check(`{"formula":"$(u+v)$ $(customTask)"}`, true)
		check(`{"formula":"$(u+v)$","other":"<script>sample</script>"}`, true)
		check(`{"formula":"$(u+v)$","Formula":"note"}`, true)
	}
}

func TestStandaloneAndDualUploads(t *testing.T) {
	for _, dual := range []bool{false, true} {
		p, site := reviewPipeline(t, dual)
		for _, chunked := range []bool{false, true} {
			for _, tc := range []struct {
				size   int
				tail   string
				status int
			}{
				{1500 << 10, "ordinary text", 0}, {1500 << 10, "<script>sample</script>", 403},
				{1500 << 10, strings.Repeat("a", 129<<10), 413}, {2100 << 10, "note", 413},
			} {
				var b bytes.Buffer
				w := multipart.NewWriter(&b)
				file, err := w.CreateFormFile("attachment", "photo.jpg")
				if err != nil {
					t.Fatal(err)
				}
				if _, err = file.Write(make([]byte, tc.size)); err != nil {
					t.Fatal(err)
				}
				if err = w.WriteField("caption", tc.tail); err != nil {
					t.Fatal(err)
				}
				if err = w.Close(); err != nil {
					t.Fatal(err)
				}
				r := reviewRequest("POST", "/attachments", w.FormDataContentType(), b.String())
				if chunked {
					r.ContentLength = -1
					r.Header.Del("Content-Length")
					r.TransferEncoding = []string{"chunked"}
				}
				got := p.Inspect(site, r, "192.0.2.73")
				if got.StatusCode != tc.status {
					t.Errorf("dual=%v chunked=%v got %s/%d want %d", dual, chunked, got.RuleID, got.StatusCode, tc.status)
				}
				replay, err := io.ReadAll(r.Body)
				if err != nil || !bytes.Equal(replay, b.Bytes()) {
					t.Fatal("lost upload replay")
				}
			}
		}
	}
}

func TestStandaloneUploadLimitsAndCapacity(t *testing.T) {
	p, site := reviewPipeline(t, false)
	site.SmartBan = true
	const ip = "192.0.2.90"
	data := strings.Repeat("a", (1<<20)+100)
	for _, ct := range []string{"text/plain", "application/json", "multipart/form-data"} {
		if got := p.Inspect(site, reviewRequest("POST", "/docs", ct, data), ip); got.StatusCode != 413 {
			t.Errorf("unexpected limit for %s: %s", ct, got.RuleID)
		}
	}
	const ct = "multipart/form-data; boundary=test"
	body := "--test\r\nContent-Disposition: form-data; name=asset; filename=image.bin\r\n\r\n" + data + "\r\n--test--\r\n"
	req := func() *http.Request { return reviewRequest("POST", "/docs", ct, body) }
	defaultSite := site
	defaultSite.CRSOverride.Enabled = false
	if got := p.Inspect(defaultSite, req(), ip); got.StatusCode != 413 {
		t.Fatal("default limit changed")
	}
	func() {
		holder := req()
		holder.ContentLength = -1
		var buf bodyinspect.Buffer
		if _, err := buf.Capture(holder, bodyinspect.Budget); err != nil {
			t.Fatal(err)
		}
		defer buf.Finish(holder)
		for range 6 {
			r := req()
			if got := p.Inspect(site, r, ip); got.StatusCode != 503 || got.RuleID != "inspection-capacity" {
				t.Fatalf("expected overload, got %s", got.RuleID)
			}
			if data, err := io.ReadAll(r.Body); err != nil || string(data) != body {
				t.Fatal("lost replay on overload")
			}
		}
	}()
	if got := p.Inspect(site, req(), ip); got.Action != "" {
		t.Fatalf("failed to recover: %s", got.RuleID)
	}
}
