package semantic

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const googleProfileScope = "https://www.googleapis.com/auth/userinfo.profile"

var (
	googleState = regexp.MustCompile(`^[A-Za-z0-9_-]{32,128}$`)
	googleCode  = regexp.MustCompile(`^4/[A-Za-z0-9_-]{32,512}$`)
	googleUser  = regexp.MustCompile(`^[0-9]{1,2}$`)
)

// The connector has proved an isolated query match on the bound Discourse
// site. Only explain the literal .profile suffix of a known scope. The
// application must still validate state and exchange the authorization code.
func googleCallback(r *http.Request, args url.Values, match string) bool {
	if r.Method != http.MethodGet || r.Host == "" || r.URL.Path != "/auth/google_oauth2/callback" ||
		match != ".profile" || args.Get("iss") != "https://accounts.google.com" ||
		!googleState.MatchString(args.Get("state")) || !googleCode.MatchString(args.Get("code")) ||
		len(r.Header.Values("X-HTTP-Method-Override")) != 0 || len(r.Header.Values("X-Method-Override")) != 0 ||
		len(r.Header.Values("X-HTTP-Method")) != 0 {
		return false
	}
	// VerifyIsolated rejects duplicate decoded parameters. Also require
	// literal field names and a closed set of callback parameters on the wire.
	for pair := range strings.SplitSeq(r.URL.RawQuery, "&") {
		name, _, _ := strings.Cut(pair, "=")
		switch name {
		case "state", "iss", "code", "scope":
		case "authuser":
			if !googleUser.MatchString(args.Get(name)) {
				return false
			}
		case "prompt":
			switch args.Get(name) {
			case "consent", "select_account", "none":
			default:
				return false
			}
		default:
			return false
		}
	}
	seen := make(map[string]bool)
	for token := range strings.SplitSeq(args.Get("scope"), " ") {
		switch token {
		case "openid", "email", "profile", googleProfileScope, "https://www.googleapis.com/auth/userinfo.email":
			if seen[token] {
				return false
			}
			seen[token] = true
		default:
			return false
		}
	}
	return seen["openid"] && seen[googleProfileScope]
}
