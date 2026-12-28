package model

// SmartBan is a site-local rolling history. Times are Unix milliseconds.
// Changed also versions a manual release, so old node reports cannot undo it.
type SmartBan struct {
	SiteID  string  `json:"site_id"`
	IP      string  `json:"ip"`
	History []int64 `json:"history"`
	Changed int64   `json:"changed"`
	Until   int64   `json:"until"`
	Reason  string  `json:"reason"`
}

type SmartNetwork struct {
	NodeID    string `json:"node_id,omitempty"`
	SiteID    string `json:"site_id"`
	Prefix    string `json:"prefix"`
	Addresses int    `json:"addresses"`
	Requests  int64  `json:"requests"`
	Malicious int64  `json:"malicious"`
	Review    bool   `json:"review"`
}

// SmartPage is separate from legacy, globally scoped fleet bans.
type SmartPage struct {
	Cursor   string         `json:"cursor,omitempty"`
	Items    []SmartBan     `json:"items,omitempty"`
	Networks []SmartNetwork `json:"networks,omitempty"`
}

type RecurringNetwork struct {
	SiteID string `json:"site_id"`
	Prefix string `json:"prefix"`
	Days   int    `json:"days"`
}

// Require local corroboration when some IP decisions came from other nodes.
func (n SmartNetwork) Eligible() bool {
	return n.Addresses >= 20 && n.Malicious >= 20 && n.Malicious*10 > n.Requests*9
}
