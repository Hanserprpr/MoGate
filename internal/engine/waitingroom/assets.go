package waitingroom

import (
	"fmt"
	"net/http"
	"path"
	"regexp"
	"strings"

	"mogate/internal/engine/challenge"
	"mogate/internal/model"
)

// ProtectedRequest is shared by admission and cache handling. The status
// endpoint looks up an existing ticket independently of the configured path.
func ProtectedRequest(req *http.Request, site model.Site) bool {
	return roomEnabled(site) && !challenge.RobotsRead(req) && req.URL.Path != StatusPath && req.URL.Path != HeartbeatPath && req.URL.Path != PresenceScriptPath &&
		matches(site.WaitingRoom.PathPattern, req.URL.Path) && !excluded(req, site.WaitingRoom.ExcludeRoutes) && !staticAsset(req)
}

var exactRoute = regexp.MustCompile(`^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS) (/[A-Za-z0-9_./~-]+)$`)

// ValidateExclusions runs when the site is compiled, never on the request path.
func ValidateExclusions(routes string) error {
	if len(routes) > 8192 {
		return fmt.Errorf("等候室排除项最多 8192 字节")
	}
	for i, line := range strings.Split(routes, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		m := exactRoute.FindStringSubmatch(line)
		if m == nil || len(m[2]) > 512 || path.Clean(m[2]) != m[2] || strings.HasPrefix(m[2], "/__mogate") {
			return fmt.Errorf("等候室排除项第 %d 行无效，请填写请求方法和精确路径，例如 POST /api/mcp", i+1)
		}
	}
	return nil
}

func excluded(req *http.Request, routes string) bool {
	if routes == "" || req.URL.RawPath != "" {
		return false
	}
	for line := range strings.SplitSeq(routes, "\n") {
		method, p, ok := strings.Cut(strings.TrimSpace(line), " ")
		if ok && method == req.Method && p == req.URL.Path {
			return true
		}
	}
	return false
}

// ProtectedDocument identifies a candidate for instrumentation. The response
// path must still verify the actual status, media type and encoding.
func ProtectedDocument(req *http.Request, site model.Site) bool {
	return ProtectedRequest(req, site) && documentNavigation(req)
}

// Keep the exception narrow: an asset directory and a public resource suffix
// must agree. Never infer a static resource from Fetch Metadata or Accept.
func staticAsset(req *http.Request) bool {
	u := req.URL
	if req.Method != http.MethodGet && req.Method != http.MethodHead ||
		req.ContentLength != 0 || req.Header.Get("Upgrade") != "" ||
		u.RawPath != "" || u.ForceQuery || !assetQuery(u.RawQuery) {
		return false
	}
	p := u.Path
	switch path.Ext(p) {
	case ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".webp", ".avif", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".otf", ".eot":
	default:
		return false
	}
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "//") || strings.Contains(p, "/.") || strings.Contains(p, "..") || !assetChars(p, true) {
		return false
	}
	dir, rest, nested := strings.Cut(p[1:], "/")
	if !nested {
		// Only well-known names at the origin root; arbitrary paths may
		// represent dynamic actions even if they look like a file.
		switch p {
		case "/favicon.ico", "/favicon.svg", "/favicon.png", "/apple-touch-icon.png", "/app.js", "/main.js", "/app.css", "/style.css", "/styles.css":
			return true
		}
		return false
	}
	switch dir {
	case "static", "assets", "css", "js", "images", "img", "fonts", "icons", "_nuxt":
	case "_next":
		if !strings.HasPrefix(rest, "static/") {
			return false
		}
	default:
		return false
	}
	for {
		segment, tail, more := strings.Cut(rest, "/")
		if !more {
			break
		}
		if strings.Contains(segment, ".") {
			return false
		}
		switch strings.ToLower(segment) {
		case "api", "admin", "private", "uploads", "download", "downloads", "auth", "account", "user", "users":
			return false
		}
		rest = tail
	}
	// A second suffix may conceal a server-side script. Only accept familiar
	// bundler markers, numeric versions or hexadecimal content fingerprints.
	_, suffix, _ := strings.Cut(rest, ".")
	for {
		tag, tail, more := strings.Cut(suffix, ".")
		if !more {
			return true
		}
		switch tag {
		case "min", "chunk", "bundle", "module", "esm", "umd", "prod":
		default:
			for _, c := range tag {
				if c >= '0' && c <= '9' || len(tag) >= 6 && (c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
					continue
				}
				return false
			}
		}
		suffix = tail
	}
}

func assetChars(s string, path bool) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || path && (c == '/' || c == '@' || c == '~') {
			continue
		}
		return false
	}
	return true
}

// Permit cache-busting versions, but not arbitrary API arguments.
func assetQuery(raw string) bool {
	if raw == "" {
		return true
	}
	if len(raw) > 128 {
		return false
	}
	key, value, ok := strings.Cut(raw, "=")
	if !ok || value == "" || !assetChars(value, false) {
		return false
	}
	switch key {
	case "v", "ver", "version", "hash", "rev", "t", "ts", "build", "_":
		return true
	}
	return false
}

// DocumentNavigation identifies a top-level page independently of queue admission.
func DocumentNavigation(req *http.Request) bool { return documentNavigation(req) }
