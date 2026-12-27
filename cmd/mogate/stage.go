//go:build ignore

// Stage the frontend build within the embed package. Go embed patterns cannot
// traverse parent directories. Run go generate ./cmd/mogate after building web/dist.
package main

import (
	"archive/zip"
	"log"
	"os"
	"path/filepath"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: go run stage.go <web/dist directory>")
	}
	dist := os.DirFS(os.Args[1])
	if _, err := os.Stat(filepath.Join(os.Args[1], "index.html")); err != nil {
		log.Fatal(err)
	}
	f, err := os.CreateTemp(".", "ui-*.zip")
	if err != nil {
		log.Fatal(err)
	}
	zw := zip.NewWriter(f)
	if err = zw.AddFS(dist); err == nil {
		err = zw.Close()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), "ui.zip")
	}
	if err != nil {
		os.Remove(f.Name())
		log.Fatal(err)
	}
}
