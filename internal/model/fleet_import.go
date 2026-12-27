package model

const (
	FleetImportMaxSites = 100
	FleetImportMaxBytes = 8 << 20
)

// FleetImportRequest contains only binding information during preflight.
// The authenticated agent determines the destination, never the request body.
type FleetImportRequest struct {
	Sites  []Site `json:"sites"`
	DryRun bool   `json:"dry_run"`
}

type FleetImportResponse struct {
	NodeID         string `json:"node_id"`
	DryRun         bool   `json:"dry_run"`
	Imported       int    `json:"imported"`
	PolicyRevision int64  `json:"policy_revision"`
	Conflicts      []int  `json:"conflicts"` // Zero-based positions in the submitted batch.
}
