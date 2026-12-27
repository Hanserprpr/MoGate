package engine

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"mogate/internal/model"
)

func IsGRPC(r *http.Request) bool {
	return strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/grpc")
}

// Keep a small independent signature set for sites without CRS enabled.
// Construction is lazy, even when the global HTTP WAF is active.
var framePatterns = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)(?:<\s*script\b|<\s*(?:img|svg|iframe)\b[^>]*\bon\w+\s*=|\bunion\s+(?:all\s+)?select\b|['"]?\s+or\s+['"]?1['"]?\s*=\s*['"]?1\b|\$\{jndi:|(?:;|&&|\||\$\()\s*(?:curl|wget|bash|sh|id|whoami|cat)\b|(?:^|\s)bash\s+-c\b|(?:\.\./)+etc/passwd)`)
})

// InspectPayload runs only the payload detector. Re-entering the full pipeline
// would count every frame against connection and request-rate policies.
func (p *Pipeline) InspectPayload(site model.Site, r *http.Request, ip, value string) model.Verdict {
	s := p.current.Load()
	ids := s.exceptions[route{site.ID, r.URL.Path}]
	if ids[ruleRef{}] {
		return model.Verdict{}
	}
	except := func(id string) bool { return ids[ruleRef{"coraza", id}] || ids[ruleRef{id: id}] }
	if s.coraza != nil && site.Engines.Coraza && (s.corazaOnly == nil || s.corazaOnly[site.ID]) && s.coraza.RuleCount() > 0 {
		// Use a private query to benefit from the existing nested percent
		// normalization and CRS presets. Never mutate the forwarded bytes.
		u := url.URL{Path: r.URL.Path}
		view := &http.Request{URL: &u, Method: "GET", Proto: "HTTP/1.1", Host: r.Host, RemoteAddr: r.RemoteAddr, Header: http.Header{"Accept": {"*/*"}, "User-Agent": {"MoGate"}}}
		for len(value) > 0 {
			n := min(len(value), 32<<10)
			u.RawQuery = "message=" + url.QueryEscape(value[:n])
			if v := s.coraza.Detect(site, view, ip, except); v.Action != "" {
				return v
			}
			if n == len(value) {
				break
			}
			value = value[n-256:]
		}
		return model.Verdict{}
	}
	if !ids[ruleRef{"wsgrpc", "frame-signature"}] && !ids[ruleRef{id: "frame-signature"}] {
		for i := 0; i < 3; i++ {
			if framePatterns().MatchString(value) {
				return model.Verdict{Engine: "wsgrpc", AttackType: "PayloadAttack", RuleID: "frame-signature", RuleMsg: "Malicious protocol payload", Action: "block", StatusCode: http.StatusForbidden}
			}
			decoded, err := url.PathUnescape(value)
			if err != nil || decoded == value {
				break
			}
			value = decoded
		}
	}
	return model.Verdict{}
}
