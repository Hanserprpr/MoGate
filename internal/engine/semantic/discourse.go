package semantic

import (
	"net/http"

	"mogate/internal/engine/discourse"
	"mogate/internal/model"
)

// Discourse is bound to one immutable policy snapshot.
type Discourse struct {
	*Adapter
	SiteID string
}

func codeFinding(id string) bool {
	switch id {
	case "sem-sqli-select", "sem-cmdi-chain", "sem-cmdi-subshell", "sem-xss-script-tag", "sem-xss-script-breakout":
		return true
	}
	return false
}

func (a Discourse) Detect(site model.Site, r *http.Request, ip string, except func(string) bool) model.Verdict {
	v := a.Adapter.Detect(site, r, ip, except)
	if site.MergedPlain || v.Action != "block" || a.SiteID == "" || site.ID != a.SiteID || except != nil || !codeFinding(v.RuleID) || r.Body == nil {
		return v
	}
	data, err := capture(r)
	if err != nil {
		return v
	}
	view := discourse.Review(r, data)
	if view == nil {
		return v
	}
	// Preserve independent findings even when a higher scoring example
	// would otherwise hide them. Recheck all fields on the prose view too.
	if a.Adapter.Detect(site, r, ip, codeFinding).Action != "" || a.Adapter.Detect(site, view.Request, ip, nil).Action != "" {
		return v
	}
	return model.Verdict{}
}
