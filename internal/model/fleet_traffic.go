package model

// FleetTrafficBucket contains absolute counters, never deltas. Minute is the
// UTC minute start in Unix seconds, exactly as recorded by the local proxy.
type FleetTrafficBucket struct {
	Timing    *TimingBucket `json:"timing,omitempty"`
	SiteID    string        `json:"site_id"`
	Minute    int64         `json:"minute"`
	Requests  int64         `json:"requests"`
	Blocked   int64         `json:"blocked"`
	LatencyNS int64         `json:"latency_ns"`
}

type FleetTrafficReport struct {
	Revision int64                `json:"revision"`
	Complete bool                 `json:"complete"`
	Buckets  []FleetTrafficBucket `json:"buckets"`
}
