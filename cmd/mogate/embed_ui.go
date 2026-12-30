//go:build embed_ui

package main

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"
)

//go:embed ui.zip
var assets []byte

func ui() http.Handler {
	dist, err := zip.NewReader(bytes.NewReader(assets), int64(len(assets)))
	if err != nil {
		panic(err)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		if name == "" {
			name = "index.html"
		}
		data, err := fs.ReadFile(dist, name)
		if err != nil && path.Ext(name) == "" {
			name = "index.html"
			data, err = fs.ReadFile(dist, name)
		}
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if name == "index.html" {
			// Revalidate the entry point so a reload picks up the current asset hashes.
			w.Header().Set("Cache-Control", "no-cache")
		}
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
	})
}
