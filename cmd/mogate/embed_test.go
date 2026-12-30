//go:build embed_ui

package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEmbeddedConsole(t *testing.T) {
	h := ui()
	for _, path := range []string{"/", "/index.html", "/dashboard", "/events"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), "text/html") || w.Body.Len() == 0 {
			t.Fatal(path, w.Code)
		}
		if w.Header().Get("Cache-Control") != "no-cache" {
			t.Fatal(path, "console entry must be revalidated")
		}
		probe := httptest.NewRecorder()
		h.ServeHTTP(probe, httptest.NewRequest("HEAD", path, nil))
		if probe.Code != 200 || !strings.HasPrefix(probe.Header().Get("Content-Type"), "text/html") || probe.Body.Len() != 0 {
			t.Fatal(path, "failed console recovery probe", probe.Code)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/assets/absent.js", nil))
	if w.Code != 404 {
		t.Fatal(w.Code)
	}
}
