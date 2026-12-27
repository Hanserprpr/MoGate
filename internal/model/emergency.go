package model

type EmergencyOptions struct {
	EnableChallenge   bool   `json:"enable_challenge"`
	ChallengeMode     string `json:"challenge_mode"`
	TightenCC         bool   `json:"tighten_cc"`
	CCMaxRequests     int    `json:"cc_max_requests"`
	CCWindowSeconds   int    `json:"cc_window_seconds"`
	CNOnly            bool   `json:"cn_only"`
	EnableWaitingRoom bool   `json:"enable_waiting_room"`
}

type EmergencyStatus struct {
	Active      bool             `json:"active"`
	ActivatedAt string           `json:"activated_at"`
	ActivatedBy string           `json:"activated_by"`
	SiteIDs     []string         `json:"site_ids"`
	Options     EmergencyOptions `json:"options"`
}

func InactiveEmergency() EmergencyStatus {
	return EmergencyStatus{SiteIDs: []string{}, Options: EmergencyOptions{
		EnableChallenge: true, ChallengeMode: "pow", TightenCC: true, CCMaxRequests: 20, CCWindowSeconds: 10,
	}}
}
