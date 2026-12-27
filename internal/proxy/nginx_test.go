package proxy

import (
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"mogate/internal/nginximport"
)

// The optional Docker fixture is in scripts/test-nginx.sh. Compare behavior
// of public requests with a live Nginx, including its own proxy_pass logic.
func TestNginxParity(t *testing.T) {
	conf := os.Getenv("MOGATE_TEST_NGINX_CONF")
	if conf == "" {
		t.Skip("use scripts/test-nginx.sh")
	}
	config, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	configText := strings.ReplaceAll(string(config), "127.0.0.1:8090", os.Getenv("MOGATE_TEST_ORIGIN_ADDRESS"))
	plan, err := nginximport.ParseConfig(configText, nginximport.ParseOptions{DefaultEnabled: true})
	if err != nil || len(plan.Candidates) != 1 || !plan.Candidates[0].Recommended {
		t.Fatal(plan, err)
	}
	m, _ := setup(t)
	m.bindHost = "127.0.0.1"
	s := plan.Candidates[0].Site
	s.ListenPort = siteFor(t, "").ListenPort
	load(t, m, s)
	client := http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, tc := range []struct {
		method, path, tenant string
		want                 int
	}{
		{"GET", "/", "", 200},
		{"HEAD", "/asset.txt", "", 200},
		{"GET", "/asset.txt", "", 200},
		{"GET", "/app/route", "", 200},
		{"GET", "/guide", "", 301},
		{"GET", "/guide/", "", 200},
		{"GET", "/archive/year?lang=zh", "", 301},
		{"GET", "/archive/year/", "", 200},
		{"GET", "/api?q=a%2Bb", "", 301},
		{"POST", "/submit?q=a%2Bb", "", 308},
		{"POST", "/submit/", "", 200},
		{"GET", "/submit/orders?q=a%2Bb", "", 200},
		{"GET", "/files/doc.txt", "", 200},
		{"GET", "/private", "", 403},
		{"GET", "/offline", "", 503},
		{"HEAD", "/offline", "", 503},
		{"GET", "/transfer/page?id=42&unused=1", "", 301},
		{"GET", "/transfer/a%20b?unused=1", "", 301},
		{"GET", "/transfer/keep/index", "", 200},
		{"GET", "/OLD/post", "", 308},
		{"HEAD", "/OLD/post", "", 308},
		{"GET", "/moved/file%20name?lang=zh%2BCN", "", 307},
		{"GET", "/api/orders?first=1&second=2", "", 200},
		{"POST", "/api/order?user=x%2By", "paid", 200},
		{"GET", "/legacy/orders?q=42", "paid", 200},
	} {
		t.Run(tc.method+tc.path, func(t *testing.T) {
			req, err := http.NewRequest(tc.method, "http://"+os.Getenv("MOGATE_TEST_NGINX_ADDRESS")+tc.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = s.Domains[0]
			req.Header.Set("Accept-Encoding", "identity")
			req.Header.Set("X-Tenant", tc.tenant)
			req.Header.Set("X-Origin-Verify", "test-marker")
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			ref, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != tc.want {
				t.Fatal(resp.StatusCode, string(ref), err)
			}
			h, body := fetchPath(t, s, tc.method, tc.path, resp.StatusCode, "X-Tenant", tc.tenant, "X-Origin-Verify", "test-marker")
			if tc.path == "/offline" {
				for _, key := range []string{"Content-Type", "Retry-After", "Cache-Control"} {
					if h.Get(key) != resp.Header.Get(key) {
						t.Errorf("%s got %q, nginx %q", key, h.Get(key), resp.Header.Get(key))
					}
				}
			}
			// Redirects have product-specific fallback HTML. Compare their
			// actual contract (status and Location), and all content bodies.
			redirect := resp.StatusCode >= 300 && resp.StatusCode < 400
			// Nginx makes local redirects absolute using its container port.
			// Resolve both against the same request authority for comparison.
			wantLocation := resp.Header.Get("Location")
			if relative, ok := strings.CutPrefix(wantLocation, "http://app.local:8080/"); ok {
				wantLocation = "/" + relative
			}
			if !redirect && body != string(ref) || redirect && h.Get("Location") == "" || h.Get("Location") != wantLocation {
				t.Errorf("got %q, %q; nginx %q, %q", body, h.Get("Location"), ref, resp.Header.Get("Location"))
			}
		})
	}
}
