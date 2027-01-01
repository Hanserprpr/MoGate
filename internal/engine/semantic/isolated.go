package semantic

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	"mogate/internal/model"
)

// VerifyIsolated is called only after the connector binds one default CRS
// detection and score to the original argument or header. No client-provided
// label, route or user agent is sufficient to overturn a detection.
func (a *Adapter) VerifyIsolated(site model.Site, r *http.Request, id int, key, value, match string) bool {
	if !a.documentChecksEnabled(site) || site.MergedPlain || len(site.SemanticEditors) != 0 || r == nil || r.URL == nil ||
		!documentHeaders(r) || !route.MatchString(r.URL.Path) || isSensitivePath(r.URL.Path) || r.URL.RawPath != "" ||
		r.URL.Opaque != "" || r.RequestURI != "" && r.RequestURI != r.URL.RequestURI() || scannerToken.MatchString(r.UserAgent()) ||
		len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || len(r.Header.Values("Trailer")) != 0 ||
		len(r.Header.Values("Transfer-Encoding")) != 0 || len(r.Header.Values("Content-Encoding")) != 0 {
		return false
	}
	raw := r.URL.RawQuery
	if len(raw) > documentBytes || strings.Count(raw, "&") >= documentFields {
		return false
	}
	args, err := url.ParseQuery(raw)
	if err != nil || raw != "" && len(args) != strings.Count(raw, "&")+1 {
		return false
	}
	seen := map[string]bool{}
	for k, vs := range args {
		folded := strings.ToLower(k)
		if len(vs) != 1 || seen[folded] || !documentName(k) || len(vs[0]) > 2048 || suspicious(vs[0]) ||
			decode(vs[0]) != vs[0] || strings.ContainsAny(vs[0], "\r\n") {
			return false
		}
		seen[folded] = true
	}
	if id == 921140 {
		if !foldedHeader(r, key, value) {
			return false
		}
	} else if id == 930120 && r.Method == http.MethodPost {
		if !pollSession(r, key, value, match) {
			return false
		}
	} else if id == 942550 {
		if !preferenceCookie(r, key, value, match) {
			return false
		}
	} else {
		if r.Method != "GET" && r.Method != "HEAD" || r.ContentLength != 0 || r.Body != nil && r.Body != http.NoBody ||
			len(r.Header.Values("Content-Type")) != 0 || len(r.Header.Values("Content-Length")) != 0 || value == "" || args.Get(key) != value {
			return false
		}
		switch id {
		case 932235:
			if !sentence(value, match) {
				return false
			}
			for k := range args {
				if k != key && (!asciiWord(args.Get(k)) || !documentMetadata(args.Get(k))) {
					return false
				}
			}
		case 930120:
			if key == "scope" {
				if !googleCallback(r, args, match) {
					return false
				}
			} else if !releaseDirectory(r, args, key, value, match) {
				return false
			}
		case 942100:
			if !oidcToken(args, key, value) {
				return false
			}
		default:
			return false
		}
	}
	s := scan{cfg: model.DefaultSemanticConfig()}
	s.cfg.Threshold = 1
	s.protocol(r)
	status := s.inspectFields(r, false, true, nil)
	return status.complete && !status.tooManyArgs && s.signals == 0
}

var (
	sentenceChars = regexp.MustCompile(`^[\pL\pM\pN ,.()]+[?!]?$`)
	sentenceWord  = regexp.MustCompile(`\pL{2,}`)
	revision      = regexp.MustCompile(`^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$`)
	webDirectory  = regexp.MustCompile(`^/(?:var|srv|opt)/(?:www|wwwroot|htdocs|html|apps|web|sites|vhosts|apache[0-9]*|tomcat[0-9]*)(?:/[A-Za-z0-9][A-Za-z0-9_-]{0,62}){1,4}$`)
	refName       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_./-]{0,95}$`)
	oauthText     = regexp.MustCompile(`^[A-Za-z0-9_.~:/ -]{1,512}$`)
)

// A command-looking word must occur inside a sentence, never in command
// position. No flags, paths, quoting, pipes, redirects or substitutions.
func sentence(v, match string) bool {
	if len(v) > 1024 || !sentenceChars.MatchString(v) || foldWide(v) != v || strings.Contains(v, "..") {
		return false
	}
	before, after, ok := strings.Cut(v, match)
	if !ok || len(sentenceWord.FindAllString(before, 2)) < 2 || len(sentenceWord.FindAllString(after, 2)) < 2 {
		return false
	}
	depth := 0
	for i, c := range v {
		switch c {
		case '(':
			if depth != 0 || i == 0 || v[i-1] != ' ' {
				return false
			}
			depth++
		case ')':
			if depth != 1 {
				return false
			}
			depth--
		}
	}
	return depth == 0 && !parseShell(v).Truncated
}

// A deployment descriptor needs a directory under an application root,
// a source revision and a branch/ref. A lone file selector cannot qualify.
func releaseDirectory(r *http.Request, args url.Values, key, value, match string) bool {
	switch strings.ToLower(key) {
	case "dir", "directory", "root", "path", "basedir", "base_path", "install_dir", "install_path":
	default:
		return false
	}
	if len(args) != 3 || !webDirectory.MatchString(value) || isSensitivePath(value) ||
		!strings.HasPrefix(value, "/"+match+"/") || r.Header.Get("Sec-Fetch-Site") != "same-origin" ||
		r.Header.Get("Sec-Fetch-Mode") != "cors" {
		return false
	}
	version, branch := false, false
	for k := range args {
		if k == key {
			continue
		}
		switch strings.ToLower(k) {
		case "version", "commit", "revision", "sha":
			version = revision.MatchString(args.Get(k))
		case "branch", "ref", "channel", "tag":
			branch = refName.MatchString(args.Get(k)) && !strings.Contains(args.Get(k), "//") && !strings.Contains(args.Get(k), "..")
		default:
			return false
		}
	}
	return version && branch
}

// Require a canonical high-diversity URL-safe binary token in an actual
// authorization code request. Do not infer randomness from length alone.
func binaryToken(v string) bool {
	if len(v) < 32 || len(v) > 172 {
		return false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(v)
	return err == nil && diverseBinary(b)
}

func diverseBinary(b []byte) bool {
	if len(b) < 24 || utf8.Valid(b) && printableText(string(b)) {
		return false
	}
	var seen [256]bool
	distinct := 0
	for _, c := range b {
		if !seen[c] {
			seen[c] = true
			distinct++
		}
	}
	return distinct >= 20
}

func oidcToken(q url.Values, key, v string) bool {
	if key != "nonce" && key != "state" && key != "code_challenge" || !binaryToken(v) ||
		q.Get("response_type") != "code" || q.Get("client_id") == "" || !strings.Contains(" "+q.Get("scope")+" ", " openid ") ||
		!VerifySafe931130(q.Get("redirect_uri")) || !strings.HasPrefix(q.Get("redirect_uri"), "https://") {
		return false
	}
	if q.Has("code_challenge") && (q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 || !binaryToken(q.Get("code_challenge"))) {
		return false
	}
	for k := range q {
		if k == "redirect_uri" {
			continue
		}
		if !oauthText.MatchString(q.Get(k)) {
			return false
		}
	}
	return true
}
