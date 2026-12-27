package proxy

import (
	"fmt"
	"io"
	"net/http"
	"strings"

	"mogate/internal/engine/ipfilter"
	"mogate/internal/model"
	"mogate/internal/visitor"
)

var maintenanceTemplate = visitor.New("maintenance", "")

// Cache both escaped pages with the immutable allowlist, off the request path.
func (r *route) prepareMaintenance() error {
	var rules []model.IPRule
	for i, value := range r.site.Maintenance.AllowIPs {
		rule := model.IPRule{IPCIDR: strings.TrimSpace(value), ListType: "whitelist"}
		if err := ipfilter.Validate(rule); err != nil {
			return fmt.Errorf("invalid maintenance.allow_ips[%d]: %w", i, err)
		}
		if r.site.Mode == "maintenance" {
			rules = append(rules, rule)
		}
	}
	if r.site.Mode != "maintenance" {
		return nil
	}
	if err := r.maintenanceAllow.Reload(rules); err != nil {
		return err
	}
	c := r.site.Maintenance
	r.maintenancePages = make(map[string]string, 2)
	for _, theme := range []string{model.PageThemeSafeLine, model.PageThemeLinear} {
		var page strings.Builder
		err := maintenanceTemplate.Execute(&page, struct {
			visitor.Page
			EstimatedTime string
		}{visitor.Page{Theme: theme, Site: r.site.Name, Badge: "HTTP 503 · MAINTENANCE", Title: c.Title, Subtitle: c.Subtitle}, c.EstimatedTime})
		if err != nil {
			return err
		}
		r.maintenancePages[theme] = page.String()
	}
	return nil
}

func (r *route) serveMaintenance(w http.ResponseWriter, pageTheme string) {
	h := w.Header()
	h.Set("Retry-After", "300")
	h.Set("Cache-Control", "no-store")
	h.Set("X-MoGate-Mode", "maintenance")
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; sandbox")
	w.WriteHeader(http.StatusServiceUnavailable)
	if pageTheme != model.PageThemeLinear {
		pageTheme = model.PageThemeSafeLine
	}
	io.WriteString(w, r.maintenancePages[pageTheme])
}
