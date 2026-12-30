package proxy

import (
	"fmt"
	"net/http"
	"testing"
	"time"
)

func TestAITrafficWithoutAccessLog(t *testing.T) {
	m, take := setupTiming(t)
	site := siteFor(t, localOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=UTF-8")
		switch r.URL.Path {
		case "/json":
			w.Header().Set("Content-Type", "application/json")
		case "/redirect":
			w.WriteHeader(302)
		case "/bad":
			w.WriteHeader(404)
		}
		fmt.Fprint(w, "sample")
	}))
	load(t, m, site)
	client := http.Client{Timeout: 3 * time.Second}
	for _, tc := range []struct {
		path, ua, ref, dest, channel string
		tagged                       bool
		status                       int
	}{
		{"/", "Mozilla/5.0", "https://chatgpt.com/c/private", "document", "ref:OpenAI", false, 200},
		{"/?utm_source=chatgpt.com", "Mozilla/5.0", "https://Claude.AI:443/", "document", "ref:Anthropic", false, 200},
		{"/?utm_source=chatgpt.com", "Mozilla/5.0", "", "", "ref:OpenAI", true, 200},
		{"/?utm_source=chatgpt.com", "Mozilla/5.0", "https://app.local/", "document", "", false, 200},
		{"/?utm_source=chatgpt.com", "Mozilla/5.0 ChatGPT-User/1.0", "https://chatgpt.com/", "document", "ChatGPT-User", false, 200},
		{"/", "Mozilla/5.0 (meta-webindexer/1.1)", "", "", "Meta-WebIndexer", false, 200},
		{"/", "Mozilla/5.0 Googlebot", "https://meta.ai/", "document", "", false, 200},
		{"/", "Mozilla/5.0", "https://chatgpt.com.invalid/", "document", "", false, 200},
		{"/", "Mozilla/5.0", "https://notchatgpt.com/", "document", "", false, 200},
		{"/", "Mozilla/5.0", "https://evil.example@chatgpt.com/", "document", "", false, 200},
		{"/", "Mozilla/5.0", "https://www.perplexity.ai/", "image", "", false, 200},
		{"/json", "Mozilla/5.0", "https://www.perplexity.ai/", "document", "", false, 200},
		{"/bad", "Mozilla/5.0", "https://www.perplexity.ai/", "document", "", false, 404},
		{"/redirect", "Mozilla/5.0", "https://www.perplexity.ai/", "document", "", false, 302},
	} {
		r, err := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d%s", site.ListenPort, tc.path), nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Host = "app.local"
		r.Header.Set("User-Agent", tc.ua)
		r.Header.Set("Referer", tc.ref)
		r.Header.Set("Sec-Fetch-Dest", tc.dest)
		r.Header.Set("Accept", "text/html")
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		got := take(tc.status, "").AI
		if got.Channel != tc.channel || got.Tagged != tc.tagged || got.Verified {
			t.Errorf("%+v got %+v", tc, got)
		}
	}
}
