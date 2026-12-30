package api

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"strings"
	"unicode"

	"mogate/internal/model"
	"mogate/internal/storage"
)

func (s *Server) audit(r *http.Request) (any, error) {
	q := r.URL.Query()
	page, size := 1, 20
	for key, dst := range map[string]*int{"page": &page, "page_size": &size} {
		if value := q.Get(key); value != "" {
			n, err := strconv.Atoi(value)
			if err != nil || n < 1 {
				return nil, bad("invalid " + key)
			}
			*dst = n
		}
	}
	start, end, err := logRange(r)
	if err != nil {
		return nil, err
	}
	return s.Store.AuditRange(page, size, q.Get("action"), q.Get("q"), q.Get("username"), start, end)
}

// These keys are part of the audit filter API. Never derive actions from a
// caller-supplied URL, query string, body, token or error message.
var auditActions = map[string]string{
	"POST /sites/{id}/cache/clear":            "site.cache.clear",
	"POST /fleet/tokens":                      "fleet.token.create",
	"DELETE /fleet/tokens/{id}":               "fleet.token.delete",
	"PUT /fleet/nodes/{id}":                   "fleet.node.update",
	"POST /fleet/nodes/{id}/sync":             "fleet.node.sync",
	"DELETE /fleet/nodes/{id}":                "fleet.node.delete",
	"POST /auth/logout":                       "auth.logout",
	"POST /events/stream/ticket":              "auth.stream_ticket",
	"POST /system/backup/export":              "backup.export_secrets",
	"GET /system/backup/export":               "backup.export",
	"POST /emergency/enable":                  "emergency.enable",
	"POST /emergency/disable":                 "emergency.disable",
	"POST /system/users":                      "user.create",
	"PUT /system/users/{username}":            "user.update",
	"DELETE /system/users/{username}":         "user.delete",
	"POST /system/settings/test-digest":       "settings.test_digest",
	"POST /rules/feeds":                       "feed.create",
	"PUT /rules/feeds/{id}":                   "feed.update",
	"DELETE /rules/feeds/{id}":                "feed.delete",
	"POST /rules/feeds/{id}/sync":             "feed.sync",
	"PUT /rules/presets":                      "rule.preset.update",
	"PUT /rules/presets/{id}":                 "rule.preset.update",
	"POST /rules/patches":                     "rule.patch.create",
	"PUT /rules/patches/{id}":                 "rule.patch.update",
	"DELETE /rules/patches/{id}":              "rule.patch.delete",
	"POST /rules/patches/{id}/sync":           "rule.patch.sync",
	"PUT /api-shield/schemas/{id}":            "api_shield.schema.update",
	"POST /auth/2fa/setup":                    "auth.2fa.setup",
	"POST /auth/2fa/enable":                   "auth.2fa.enable",
	"POST /auth/2fa/disable":                  "auth.2fa.disable",
	"POST /auth/login":                        "auth.login",
	"PUT /auth/password":                      "auth.password",
	"POST /events/{id}/ban-ip":                "event.ban",
	"POST /events/{id}/whitelist":             "event.whitelist",
	"POST /sites":                             "site.create",
	"POST /sites/batch":                       "site.batch",
	"PUT /sites/{id}":                         "site.update",
	"PATCH /sites/{id}/mode":                  "site.mode",
	"DELETE /sites/{id}":                      "site.delete",
	"POST /sites/{id}/waiting-room/clear":     "site.waiting_room.clear",
	"POST /sites/{id}/encrypt-preview":        "site.encrypt.preview",
	"POST /sites/{id}/dlp-preview":            "site.dlp.preview",
	"POST /rules/ip":                          "rule.ip.create",
	"DELETE /rules/ip/{id}":                   "rule.ip.delete",
	"PUT /rules/geo":                          "rule.geo.update",
	"PUT /rules/coraza/groups/{id}":           "rule.coraza.update",
	"PUT /rules/coraza/settings":              "engine.coraza.update",
	"POST /rules/custom":                      "rule.custom.create",
	"PUT /rules/custom/{id}":                  "rule.custom.update",
	"DELETE /rules/custom/{id}":               "rule.custom.delete",
	"POST /rules/cc":                          "rule.cc.create",
	"PUT /rules/cc/{id}":                      "rule.cc.update",
	"DELETE /rules/cc/{id}":                   "rule.cc.delete",
	"PUT /engines/semantic":                   "engine.semantic.update",
	"PUT /engines/crowdsec":                   "engine.crowdsec.update",
	"DELETE /engines/crowdsec/decisions/{id}": "engine.crowdsec.decision.delete",
	"PUT /engines/openappsec":                 "engine.openappsec.update",
	"POST /engines/openappsec/ingest":         "engine.openappsec.ingest",
	"POST /engines/test":                      "engine.test",
	"PUT /system/settings":                    "settings.update",
	"POST /system/settings/test-alert":        "settings.test_alert",
	"POST /system/backup/import":              "backup.import",
}

type loginAuditKey struct{}

// Log only bounded printable identifiers, including on failed login attempts.
func auditLabel(value string) string {
	var out strings.Builder
	for i, r := range value {
		if i >= 256 {
			break
		}
		if unicode.IsPrint(r) {
			out.WriteRune(r)
		}
	}
	return strings.TrimSpace(out.String())
}

func (s *Server) audited(pattern string, fn endpoint) endpoint {
	method, path, _ := strings.Cut(pattern, " ")
	action := auditActions[pattern]
	if (method == "GET" || method == "HEAD") && action == "" {
		return fn
	}
	if action == "" {
		action = pattern // Also cover newly registered mutations.
	}
	return func(r *http.Request) (any, error) {
		// Resolve before the action can replace trusted proxy settings.
		entry := storage.AuditLog{Action: action, ClientIP: s.proxy.ClientIP(r), Target: r.PathValue("id"), Detail: pattern, Status: "failed"}
		if strings.HasPrefix(action, "user.") {
			entry.Target = r.PathValue("username")
		}
		if action == "auth.login" {
			r = r.WithContext(context.WithValue(r.Context(), loginAuditKey{}, &entry.Username))
		} else {
			entry.Username = currentUser(r).Username
		}
		data, err := fn(r)
		var batchIDs []string
		if err == nil {
			entry.Status = "success"
			switch v := data.(type) {
			case fleetTokenResponse:
				entry.Target = v.ID
			case map[string]string:
				if action == "user.create" {
					entry.Target = v["username"]
				}
			case map[string]bool:
				if action == "auth.login" && v["requires_2fa"] {
					entry.Status = "pending"
				}
			case model.EmergencyStatus:
				if v.Active {
					entry.Target = strings.Join(v.SiteIDs, ",")
				}
			case model.Site:
				entry.Target = v.Name
				entry.Detail = pattern + " " + v.ID + " mode=" + v.Mode
			case siteBatchResult:
				batchIDs = v.ids
				entry.Detail = pattern + " " + v.operation + " updated=" + strconv.Itoa(v.Updated)
			case model.SmartBan:
				entry.Target = v.IP
				entry.Detail = pattern + " " + v.SiteID
			case model.IPRule:
				entry.Target = v.IPCIDR
				entry.Detail = pattern + " " + v.ID + " " + v.ListType
			case model.CustomRule:
				entry.Target = v.Name
				entry.Detail = pattern + " " + v.ID
			case model.CCRule:
				entry.Target = v.Name
				entry.Detail = pattern + " " + v.ID
			}
		}
		entry.Username = auditLabel(entry.Username)
		entry.Target = auditLabel(entry.Target)
		if len(batchIDs) != 0 {
			// Limit each verified ID separately so later targets remain searchable.
			labels := make([]string, len(batchIDs))
			for i, id := range batchIDs {
				labels[i] = auditLabel(id)
			}
			entry.Target = strings.Join(labels, ",")
		}
		entry.Detail = auditLabel(entry.Detail)
		if entry.Target == "" {
			entry.Target = path
		}
		if entry.Username == "" {
			entry.Username = "unknown"
		}
		if recordErr := s.Store.RecordAudit(entry); recordErr != nil {
			// The endpoint may have committed already. Reporting the mutation
			// as failed would invite a duplicate retry.
			log.Printf("audit write failed for %s: %v", action, recordErr)
		}
		return data, err
	}
}
