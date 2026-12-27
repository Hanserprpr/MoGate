// Package visitor builds the built-in pages from the same static assets that
// Vite imports for the console. Only the proxy adds executable scripts.
package visitor

import (
	"embed"
	"html/template"
	"strings"

	"mogate/internal/model"
)

//go:embed assets/*
var assets embed.FS

func asset(name string) string {
	b, err := assets.ReadFile("assets/" + name)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// New assembles trusted fragments once, before html/template escapes any data.
func New(kind, script string) *template.Template {
	source := strings.NewReplacer(
		"/*styles*/", asset("page.css"),
		"PAGE_KIND", kind,
		"<!--widget-->", asset(kind+".html"),
		"<!--script-->", script,
	).Replace(asset("page.html"))
	return template.Must(template.New(kind).Parse(source))
}

type Page struct {
	Theme, Nonce, Site, Badge, Title, Subtitle string
}

func (p Page) PageTheme() string {
	if p.Theme == model.PageThemeLinear {
		return model.PageThemeLinear
	}
	return model.PageThemeSafeLine
}
