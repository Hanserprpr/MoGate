// Package trap flags requests for addresses that a site does not have.
// Real visitors never open them, so a deliberate hit is strong scan evidence.
package trap

import (
	"net/http"
	"path"
	"regexp"
	"strings"

	"mogate/internal/model"
)

const (
	RuleID = "trap-path"
	// Scored marks a deliberate request. Unscored is still blocked, but the
	// source must not be penalized for it.
	Scored   = "Trap"
	Unscored = "TrapLink"
)

type Detector struct{}

func (Detector) Detect(site model.Site, r *http.Request, _ string, except func(string) bool) model.Verdict {
	c := site.Traps
	if !c.Active() || except != nil && except(RuleID) {
		return model.Verdict{}
	}
	entry := match(c.Paths, r.URL.Path)
	if entry == "" {
		return model.Verdict{}
	}
	v := model.Verdict{Engine: "trap", AttackType: Scored, RuleID: RuleID, RuleMsg: "访问陷阱路径",
		MatchedPayload: entry, Action: c.Mode, StatusCode: http.StatusForbidden}
	if referred(r) {
		v.AttackType, v.RuleMsg = Unscored, "经页面引用访问陷阱路径，不计入封禁"
	} else if crawler.MatchString(r.UserAgent()) || aiSearch.MatchString(r.UserAgent()) || aiUser.MatchString(r.UserAgent()) {
		v.AttackType, v.RuleMsg = Unscored, "搜索引擎访问陷阱路径，不计入封禁"
	}
	return v
}

func match(paths []string, raw string) string {
	if len(paths) == 0 || raw == "" || raw == "/" {
		return ""
	}
	p := strings.ToLower(path.Clean(raw))
	for _, entry := range paths {
		if dir, ok := strings.CutSuffix(entry, "/"); ok {
			if rest, under := strings.CutPrefix(p, dir); under && (rest == "" || rest[0] == '/') {
				return entry
			}
		} else if p == entry {
			return entry
		}
	}
	return ""
}

// Search crawlers follow links that anyone can publish. The user agent is not
// proof of identity. A forged one only avoids the score, never the block.
var (
	crawler  = regexp.MustCompile(`(?i)\b(?:googlebot|google-inspectiontool|bingbot|baiduspider|360spider|sogou web spider|yisouspider|bytespider|yandexbot|duckduckbot|applebot|petalbot)\b`)
	aiSearch = model.BotPattern("search")
	aiUser   = model.BotPattern("user")
)

// referred reports whether a page led the browser here. Anyone can embed or
// link a trap address, even inside a forum post on the same site, so such a
// request says nothing about the visitor's intent.
func referred(r *http.Request) bool {
	if from := r.Header.Get("Sec-Fetch-Site"); from != "" {
		return from != "none"
	}
	// Plain HTTP and old browsers send no fetch metadata.
	return r.Header.Get("Referer") != "" || r.Header.Get("Origin") != "" || strings.HasPrefix(r.Header.Get("Accept"), "image/")
}
