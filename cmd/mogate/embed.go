package main

// go:embed cannot traverse parent directories. Stage the console
// as a package-local archive before building with -tags embed_ui.
//go:generate go run stage.go ../../web/dist
