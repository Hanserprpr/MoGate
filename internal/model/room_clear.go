package model

import "time"

// FleetRoomClear is a single-use instruction bound to one deployment. It
// travels only in the authenticated heartbeat response for the target node.
type FleetRoomClear struct {
	ID        string    `json:"id"`
	NodeID    string    `json:"node_id"`
	SiteID    string    `json:"site_id"`
	Revision  int64     `json:"revision"`
	SiteStamp int64     `json:"site_stamp"`
	ExpiresAt time.Time `json:"expires_at"`
}

// FleetRoomAck is carried alongside the next, post-clear room sample.
type FleetRoomAck struct {
	ID       string `json:"id"`
	SiteID   string `json:"site_id"`
	Revision int64  `json:"revision"`
	Success  bool   `json:"success"`
}
