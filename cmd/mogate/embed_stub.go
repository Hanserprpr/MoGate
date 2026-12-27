//go:build !embed_ui

package main

import (
	"io"
	"net/http"
)

func ui() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, "墨关 MoGate control plane\nAPI health: /api/v1/health\nConsole assets are not embedded in this build.\n")
	})
}
