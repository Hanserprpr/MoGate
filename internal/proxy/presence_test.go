package proxy

import (
	"compress/gzip"
	"io"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"mogate/internal/engine/waitingroom"
	"mogate/internal/model"
)

const roomHTML = `<!doctype html><html><head><!-- </head> --><script>let tag="</head>"</script><title>测试</title></head><body>test</body></html>`

func admittedSite(t *testing.T, upstream string) model.Site {
	t.Helper()
	site := siteFor(t, upstream)
	site.WaitingRoom = model.DefaultWaitingRoom()
	site.WaitingRoom.Enabled = true
	return site
}

func TestPresenceProxy(t *testing.T) {
	m, _ := setup(t)
	const csp = "default-src 'none'; script-src 'self'; connect-src 'self'"
	site := admittedSite(t, localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=UTF-8")
		h.Set("Content-Security-Policy", csp)
		h.Set("Cache-Control", "public, max-age=600")
		h.Set("CDN-Cache-Control", "public, max-age=600")
		h.Set("ETag", `"version"`)
		h.Set("Last-Modified", "Sun, 06 Nov 1994 08:49:37 GMT")
		h.Set("Accept-Ranges", "bytes")
		h.Set("Digest", "old")
		switch r.URL.Path {
		case "/app/download":
			h.Set("Content-Disposition", "attachment")
		case "/app/json":
			h.Set("Content-Type", "application/json")
		case "/app/stream":
			h.Set("Content-Type", "text/event-stream")
		case "/app/charset":
			h.Set("Content-Type", "text/html; charset=GBK")
		case "/app/csp":
			h.Add("Content-Security-Policy", "script-src 'none'")
		case "/app/policy":
			h.Add("Cache-Control", "no-transform")
		case "/app/unbuffered":
			h.Set("X-Accel-Buffering", "no")
		case "/app/not-modified":
			w.WriteHeader(304)
			return
		case "/app/error":
			w.WriteHeader(500)
		case "/app/partial":
			w.WriteHeader(206)
		}
		io.WriteString(w, roomHTML)
	}))
	site.WaitingRoom.PathPattern = "/app"
	site.Web = &model.WebConfig{HTTPPolicy: model.HTTPPolicy{Cache: &model.ProxyCache{TTL: 60, MaxMB: 1}}}
	load(t, m, site)
	for _, head := range [][]string{{"Accept", "text/html"}, {"Sec-Fetch-Dest", "document", "Sec-Fetch-Mode", "navigate"}} {
		h, body := fetchPath(t, site, "GET", "/app", 200, head...)
		want := strings.Replace(roomHTML, "</title>", "</title>"+presenceTag, 1)
		if body != want || h.Get("Content-Length") != strconv.Itoa(len(want)) || h.Get("Content-Security-Policy") != csp ||
			h.Get("Cache-Control") != "private, no-store" || h.Get("X-MoGate-Cache") != "BYPASS" || !strings.Contains(h.Get("Set-Cookie"), "__mogate_wr_") {
			t.Fatalf("admitted page %v %s", h, body)
		}
		for _, key := range []string{"ETag", "Last-Modified", "Digest", "Accept-Ranges", "CDN-Cache-Control"} {
			if h.Get(key) != "" {
				t.Errorf("stale header %s", key)
			}
		}
	}
	for _, tc := range []struct {
		path string
		code int
	}{
		{"download", 200}, {"json", 200}, {"stream", 200}, {"charset", 200}, {"csp", 200}, {"policy", 200},
		{"unbuffered", 200}, {"not-modified", 304}, {"error", 500}, {"partial", 206},
	} {
		h, body := fetchPath(t, site, "GET", "/app/"+tc.path, tc.code, "Accept", "text/html")
		if tc.code == 304 && body != "" || tc.code != 304 && body != roomHTML || !strings.Contains(h.Get("Cache-Control"), "no-store") {
			t.Errorf("%s: %v %q", tc.path, h, body)
		}
	}
	for _, pair := range [][]string{{"Range", "bytes=0-1"}, {"X-Requested-With", "XMLHttpRequest"}, {"Sec-Fetch-Mode", "cors"}, {"Sec-Fetch-Dest", "iframe"}, {"Sec-Purpose", "prefetch"}, {"Cache-Control", "no-transform"}} {
		_, body := fetchPath(t, site, "GET", "/app", 200, "Accept", "text/html", pair[0], pair[1])
		if body != roomHTML {
			t.Errorf("modified %v: %s", pair, body)
		}
	}
	h, body := fetchPath(t, site, "GET", "/public", 200, "Accept", "text/html")
	if body != roomHTML || !strings.Contains(h.Get("Cache-Control"), "public") || h.Get("Set-Cookie") != "" {
		t.Fatalf("unrelated path changed %v %s", h, body)
	}
}

func TestPresenceStaticAndQueue(t *testing.T) {
	m, _ := setup(t)
	dir := t.TempDir()
	asset(t, dir, "index.html", samplePage)
	asset(t, dir, "index.html.gz", gzipPayload(t, samplePage))
	asset(t, dir, "assets/main.js", "javascript")
	site := admittedSite(t, "")
	site.Routes = []model.PathRoute{{Path: "/", Root: dir, SPA: true, CacheSeconds: 600}}
	site.WaitingRoom.MaxConcurrent = 1
	load(t, m, site)
	h, body := fetchPath(t, site, "GET", "/home", 200, "Accept", "text/html", "Accept-Encoding", "gzip")
	if body != strings.Replace(samplePage, "<body>", "<body>"+presenceTag, 1) || h.Get("ETag") != "" || h.Get("Cache-Control") != "private, no-store" {
		t.Fatalf("static page %v %q", h, body)
	}
	pass, _, _ := strings.Cut(h.Get("Set-Cookie"), ";")
	h, body = fetchPath(t, site, "GET", "/", 206, "Accept", "text/html", "Range", "bytes=0-3", "Cookie", pass)
	if body != samplePage[:4] || h.Get("Content-Range") == "" {
		t.Fatalf("range changed %v %q", h, body)
	}
	h, body = fetchPath(t, site, "GET", "/assets/main.js", 200)
	if body != "javascript" || h.Get("Cache-Control") != "max-age=600" || h.Get("Set-Cookie") != "" {
		t.Fatalf("asset affected %v %q", h, body)
	}
	_, body = fetchPath(t, site, "GET", "/", 200, "Accept", "text/html")
	if strings.Contains(body, presenceTag) || !strings.Contains(body, waitingroom.StatusPath) {
		t.Fatalf("expected queue, got %q", body)
	}
}

func TestPresenceDynamicGzip(t *testing.T) {
	for _, buffering := range []string{"on", "off"} {
		t.Run(buffering, func(t *testing.T) { checkPresenceDynamicGzip(t, buffering) })
	}
}

func checkPresenceDynamicGzip(t *testing.T, buffering string) {
	m, _ := setup(t)
	compressed := gzipPayload(t, roomHTML)
	site := admittedSite(t, localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Encoding", "gzip")
		io.WriteString(w, compressed)
	}))
	site.DynamicEncrypt = model.DefaultDynamicEncrypt()
	site.DynamicEncrypt.Enabled = true
	site.Web = &model.WebConfig{HTTPPolicy: model.HTTPPolicy{Proxy: model.ProxyOptions{Buffering: buffering}, Compression: &model.Compression{Gzip: true}}}
	load(t, m, site)
	h, raw := fetchPath(t, site, "GET", "/", 200, "Accept-Encoding", "gzip", "Accept", "text/html")
	if h.Get("Content-Encoding") != "gzip" || h.Get("X-MoGate-Dynamic-Protect") != "1" {
		t.Fatalf("missing protection %v", h)
	}
	z, err := gzip.NewReader(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	decoded, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(roomHTML, "</title>", "</title>"+presenceTag, 1)
	checkPayload(t, string(decoded), want)
	// Execute the actual loader and check what reaches document.write.
	t.Run("loader", func(t *testing.T) {
		node, err := exec.LookPath("node")
		if err != nil {
			t.Skip("optional loader test requires Node.js")
		}
		_, rest, _ := strings.Cut(string(decoded), "<script>")
		loader, _, _ := strings.Cut(rest, "</script>")
		cmd := exec.Command(node, "-")
		cmd.Stdin = strings.NewReader(`const document={open(){},write(s){process.stdout.write(s)},close(){}};` + loader)
		if got, err := cmd.CombinedOutput(); err != nil || string(got) != want {
			t.Fatalf("loader: %v %q", err, got)
		}
	})
}

func TestPresenceBoundedAndSafe(t *testing.T) {
	large := roomHTML + strings.Repeat("x", protectLimit)
	nearLimit := large[:protectLimit]
	for _, tc := range []struct {
		name, raw, encoding string
		encrypted, change   bool
	}{
		{"stream", large, "", false, true},
		{"oversize head", "<head>" + strings.Repeat(" ", presencePrefixLimit) + "</head>", "", false, false},
		{"invalid gzip", roomHTML, "gzip", false, false},
		{"unsupported", roomHTML, "deflate", false, false},
		{"decoded limit", gzipPayload(t, large), "gzip", false, false},
		{"encrypted limit", nearLimit, "", true, false},
		{"encrypted compressed limit", gzipPayload(t, nearLimit), "gzip", true, false},
		{"base", `<head><base href="//example.org"></head>`, "", false, false},
		{"meta", `<head><meta content="script-src 'none'" http-equiv="Content-Security-Policy"></head>`, "", false, false},
		{"duplicate", "<head>" + presenceTag + "</head>", "", false, false},
		{"fragment", "<div>hello</div>", "", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origin := strings.NewReader(tc.raw)
			resp := &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(origin), ContentLength: -1}
			resp.Header.Set("Content-Type", "text/html")
			resp.Header.Set("Content-Encoding", tc.encoding)
			if err := insertPresence(resp, &requestState{presence: true}, tc.encrypted); err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if !tc.encrypted && tc.encoding == "" && len(tc.raw)-origin.Len() > presencePrefixLimit {
				t.Fatal("read past prefix")
			}
			want := tc.raw
			if tc.change {
				want = strings.Replace(want, "</title>", "</title>"+presenceTag, 1)
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil || string(body) != want || resp.Header.Get("Content-Encoding") != tc.encoding || resp.ContentLength != -1 {
				t.Fatalf("body length %d, err %v, headers %v", len(body), err, resp.Header)
			}
		})
	}
}

func TestPresenceUnbufferedExclusions(t *testing.T) {
	m, _ := setup(t)
	site := admittedSite(t, localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/csp" {
			w.Header().Set("Content-Security-Policy", "script-src 'none'")
		}
		if r.URL.Path == "/deny" {
			w.Header().Set("Cache-Control", "no-transform")
		}
		io.WriteString(w, roomHTML)
	}))
	site.Web = &model.WebConfig{HTTPPolicy: model.HTTPPolicy{Proxy: model.ProxyOptions{Buffering: "off"}}}
	site.DynamicEncrypt = model.DefaultDynamicEncrypt()
	site.DynamicEncrypt.Enabled = true
	load(t, m, site)
	for _, path := range []string{"/api/excluded", "/csp"} {
		_, body := fetchPath(t, site, "GET", path, 200, "Accept", "text/html")
		if body != roomHTML {
			t.Fatal("unbuffered response changed", path)
		}
	}
	_, body := fetchPath(t, site, "GET", "/deny", 200, "Accept", "text/html")
	checkPayload(t, body, roomHTML)
}

func TestPresenceRecoveryProxy(t *testing.T) {
	m, sink := setup(t)
	site := admittedSite(t, localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("internal recovery reached application", r.URL.Path)
	}))
	site.WaitingRoom.PathPattern = "/quiz"
	load(t, m, site)
	headers := []string{"Sec-Fetch-Site", "same-origin", "X-MoGate-Presence", "1"}
	fetchPath(t, site, "POST", waitingroom.HeartbeatPath, 409, headers...)
	join := append(headers, waitingroom.RecoveryHeader, "1")
	h, _ := fetchPath(t, site, "POST", waitingroom.HeartbeatPath, 204, join...)
	pass, _, _ := strings.Cut(h.Get("Set-Cookie"), ";")
	if !strings.HasPrefix(pass, "__mogate_wr_pass=") {
		t.Fatal("recovery did not issue a pass")
	}
	fetchPath(t, site, "POST", waitingroom.HeartbeatPath, 204, append(headers, "Cookie", pass)...)
	if stats := m.WaitingRoomStats(site); stats.ActiveUsers != 1 || *stats.OnlineUsers != 1 || sink.requests.Load() != 0 {
		t.Fatal("unexpected occupancy or application traffic", stats)
	}
	m.ClearWaitingRoom(site.ID)
	if err := m.pipeline.Reload(model.Policy{IPRules: []model.IPRule{{ID: "deny", IPCIDR: "127.0.0.0/8", ListType: "blacklist"}}}); err != nil {
		t.Fatal(err)
	}
	fetchPath(t, site, "POST", waitingroom.HeartbeatPath, 403, join...)
	if stats := m.WaitingRoomStats(site); stats.ActiveUsers != 0 || stats.QueuedUsers != 0 {
		t.Fatal("blocked recovery consumed capacity", stats)
	}
}
