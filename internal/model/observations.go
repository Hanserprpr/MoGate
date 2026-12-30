package model

import "time"

// FleetObservations contains only display data. The matching policy revision
// fixes the order of the default pool and subsequent per-route pools.
type FleetObservations struct {
	Sites   map[string]SiteObservation `json:"sites,omitempty"`
	Engines *EngineObservation         `json:"engines,omitempty"`
}

type EngineObservation struct {
	CrowdSec     string    `json:"crowdsec"`
	LastSync     time.Time `json:"last_sync"`
	FeedbackLost uint64    `json:"feedback_lost"`
	OpenAppSec   string    `json:"openappsec"`
	CorazaRules  int       `json:"coraza_rules"`
}

type SiteObservation struct {
	Certificate *CertificateObservation `json:"certificate,omitempty"`
	Probes      []ProbeObservation      `json:"probes,omitempty"`
}

type CertificateObservation struct {
	Status    string `json:"status"`
	Issuer    string `json:"issuer,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

type ProbeObservation struct {
	Healthy   bool    `json:"ok"`
	LatencyMS float64 `json:"ms"`
}
