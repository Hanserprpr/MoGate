package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"mogate/internal/model"
)

func TestMaintenanceResolvedIP(t *testing.T) {
	m, sink := setup(t)
	var forwarded atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		w.Write([]byte(r.Header.Get("X-Real-IP")))
	}))
	defer up.Close()
	site := siteFor(t, up.URL)
	site.Name, site.Mode = "<Demo>", "maintenance"
	site.Maintenance = model.MaintenanceConfig{
		Title: "<维护>", Subtitle: "请稍候 & 再试", EstimatedTime: "预计 <10 分钟",
		AllowIPs: []string{"203.0.113.0/24", "2001:db8::f"},
	}
	load(t, m, site)
	// The fixture sends a matching XFF, but its TCP peer is not allowed.
	resp, body := request(t, up.Client(), site, "app.local", "/", "")
	if resp.StatusCode != 503 || resp.Header.Get("Retry-After") != "300" ||
		resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-MoGate-Mode") != "maintenance" ||
		resp.Header.Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatal(resp.StatusCode, resp.Header)
	}
	for _, want := range []string{"&lt;Demo&gt;", "&lt;维护&gt;", "请稍候 &amp; 再试", "预计 &lt;10 分钟", "<svg", "@keyframes"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in maintenance page", want)
		}
	}
	if strings.Contains(body, "<Demo>") || strings.Contains(body, "<维护>") || forwarded.Load() != 0 || len(sink.events) != 0 {
		t.Fatal("maintenance must escape text and terminate locally without an attack verdict")
	}

	site.Maintenance.AllowIPs[0] = "198.51.100.0/24" // Published snapshots must be immutable.
	if err := m.SetSettings(model.Settings{RealIPMode: "xff"}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ip   string
		want int
	}{
		{"203.0.113.27", 200}, {"203.0.114.27", 503}, {"2001:db8::f", 200}, {"2001:db8::e", 503},
	} {
		req := httptest.NewRequest("GET", "http://app.local/", nil)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("X-Forwarded-For", tc.ip)
		rec := httptest.NewRecorder()
		m.serve(endpoint{port: site.ListenPort}, rec, req)
		if rec.Code != tc.want || tc.want == 200 && rec.Body.String() != tc.ip {
			t.Fatalf("ip=%s status=%d body=%s", tc.ip, rec.Code, rec.Body)
		}
	}
	if forwarded.Load() != 2 {
		t.Fatal("unexpected upstream requests", forwarded.Load())
	}
}
