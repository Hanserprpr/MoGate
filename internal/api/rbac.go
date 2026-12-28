package api

import (
	"net/http"
	"strings"
)

// Use the registered route, so alternate URL encodings cannot change permission checks.
func authorized(role, method, path string) bool {
	if role == "admin" {
		return true
	}
	if role != "operator" && role != "auditor" {
		return false
	}
	if strings.HasPrefix(path, "/sites/import/nginx/") {
		return role == "operator" && method == "POST" && (path == nginxPreviewPath || path == "/sites/import/nginx/apply")
	}
	if strings.HasPrefix(path, "/fleet/") {
		return method == "GET" && path == "/fleet/nodes" ||
			role == "operator" && method == "POST" && path == "/fleet/nodes/{id}/sync"
	}
	if method == "POST" && (path == "/auth/logout" || path == "/events/stream/ticket") {
		return true
	}
	if path == "/auth/password" || strings.HasPrefix(path, "/auth/2fa/") {
		return true
	}
	if strings.HasPrefix(path, "/emergency/") {
		return role == "operator"
	}
	if strings.HasPrefix(path, "/system/users") {
		return false
	}
	if role == "operator" && (strings.HasPrefix(path, "/system/settings") || strings.HasPrefix(path, "/system/backup")) {
		return false
	}
	if method == "GET" {
		return true
	}
	if role == "auditor" {
		return false
	}
	if path == "/rules/coraza/settings" || path == "/rules/smart-bans/confirm" {
		return false
	}
	if method == "POST" && path == "/engines/test" {
		return true
	}
	group, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	switch group {
	case "sites", "events", "rules", "selftest":
		return true
	}
	return false
}

func protected(method, path string, fn endpoint) endpoint {
	if path == "/auth/login" || path == "/health" {
		return fn
	}
	return func(r *http.Request) (any, error) {
		if !authorized(currentUser(r).Role, method, path) {
			return nil, &clientError{403, "insufficient permissions"}
		}
		return fn(r)
	}
}
