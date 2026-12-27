package proxy

import (
	"context"
	"fmt"
	"mogate/internal/model"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSiteRealIPChain(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "127.0.0.1:123"
	for _, tc := range []struct {
		recursive   bool
		chain, want string
	}{
		{false, "192.0.2.2, 127.0.0.2", "127.0.0.2"},
		{true, "192.0.2.2, 127.0.0.2", "192.0.2.2"},
		{true, "192.0.2.2, bad, 127.0.0.2", "127.0.0.2"},
		{true, "192.0.2.2, [2001:db8::1]:443", "2001:db8::1"},
		{true, "192.0.2.2, 198.51.100.4,127.0.0.2", "198.51.100.4"},
	} {
		resolver, err := siteRealIPResolver(model.SiteRealIP{Header: "X-Forwarded-For", TrustedProxies: []string{"127.0.0.0/8"}, Recursive: tc.recursive})
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Forwarded-For", tc.chain)
		if got := resolver.Resolve(req); got != tc.want {
			t.Errorf("%s got %s want %s", tc.chain, got, tc.want)
		}
	}
}

func TestSiteRealIPAndPathAccessLog(t *testing.T) {
	m, _ := setup(t)
	dir := t.TempDir()
	origin := localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", "trace-17")
		if r.Header.Get("Forwarded") != "" {
			t.Error("unexpected Forwarded header")
		}
		fmt.Fprint(w, r.Header.Get("X-Real-IP"))
	})
	site := siteFor(t, origin)
	site.Web = &model.WebConfig{RealIP: &model.SiteRealIP{Header: "X-Edge-IP", TrustedProxies: []string{"127.0.0.1/32"}}, AccessLog: &model.AccessLogConfig{Format: "$uri rid=$upstream_http_x_request_id"}}
	site.Routes = []model.PathRoute{{Path: "/quiet/", Policy: &model.HTTPPolicy{AccessLogOff: true}, Upstreams: []model.Upstream{{URL: origin}}}}
	other := site
	other.ID = "two"
	other.Domains = []string{"other.local"}
	other.Web = &model.WebConfig{RealIP: &model.SiteRealIP{Header: "X-Edge-IP"}}
	if err := m.ReloadConfig([]model.Site{site, other}, *m.settings.Load(), dir, nil); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		site       model.Site
		path, want string
	}{{site, "/quiet/a", "192.0.2.1"}, {site, "/article?id=2", "192.0.2.1"}, {other, "/article", "127.0.0.1"}} {
		if _, body := fetchPath(t, tc.site, "GET", tc.path, 200, "X-Edge-IP", "192.0.2.1", "Forwarded", "for=192.0.2.55"); body != tc.want {
			t.Fatal(tc.path, body)
		}
	}
	page, err := m.AccessLogs(context.Background(), dir, site.ID, "", 0, 10)
	if err != nil || len(page.Items) != 1 || page.Items[0].Line != "/article rid=trace-17" || page.Items[0].IP != "192.0.2.1" {
		t.Fatal(page, err)
	}
	site.Web.AccessLog.LimitClientFields = true
	if err := m.ReloadConfig([]model.Site{site}, *m.settings.Load(), dir, nil); err != nil {
		t.Fatal(err)
	}
	fetchPath(t, site, "GET", "/compact?name=example", 200, "X-Edge-IP", "192.0.2.1")
	page, err = m.AccessLogs(context.Background(), dir, site.ID, "compact", 0, 10)
	if err != nil || len(page.Items) != 1 || page.Items[0].IP != "" || page.Items[0].URI != "/compact" || page.Items[0].UserAgent != "" || page.Items[0].Line != "/compact rid=trace-17" {
		t.Fatal(page, err)
	}
}
