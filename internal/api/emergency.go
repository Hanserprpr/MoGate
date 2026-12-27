package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"mogate/internal/engine/ratelimit"
	"mogate/internal/model"
	"mogate/internal/storage"
)

func (s *Server) emergencyStatus(*http.Request) (any, error) {
	return s.Store.EmergencyStatus()
}

func (s *Server) enableEmergency(r *http.Request) (any, error) {
	// Decode over defaults so an explicit false remains distinct from omission.
	var input struct {
		SiteIDs []string `json:"site_ids"`
		model.EmergencyOptions
	}
	input.EmergencyOptions = model.InactiveEmergency().Options
	// A misspelled site_ids would otherwise select every enabled site.
	var raw json.RawMessage
	if err := decode(r, &raw); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		return nil, bad("invalid emergency options or site_ids")
	}
	if input.ChallengeMode != "pow" && input.ChallengeMode != "captcha" {
		return nil, bad("challenge_mode must be pow or captcha")
	}
	if input.TightenCC {
		if err := ratelimit.Validate(model.CCRule{PathPattern: "*", Action: "block", MaxRequests: input.CCMaxRequests, WindowSeconds: input.CCWindowSeconds}); err != nil {
			return nil, bad(err.Error())
		}
	}
	return s.changeEmergency(model.EmergencyStatus{Active: true, ActivatedBy: currentUser(r).Username, SiteIDs: input.SiteIDs, Options: input.EmergencyOptions})
}

func (s *Server) disableEmergency(*http.Request) (any, error) {
	return s.changeEmergency(model.InactiveEmergency())
}

func (s *Server) changeEmergency(next model.EmergencyStatus) (any, error) {
	s.write.Lock()
	defer s.write.Unlock()
	settings, err := s.Store.Settings()
	if err != nil {
		return nil, err
	}
	policy, err := s.loadBasePolicy()
	if err != nil {
		return nil, err
	}
	if next.Active {
		next.ActivatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	status, err := s.Store.ChangeEmergency(next, policy, func(policy model.Policy, commit func() error) error {
		publish, err := s.pipeline.Prepare(policy)
		if err != nil {
			return bad(err.Error())
		}
		return s.applySites(policy.Sites, settings, func() error {
			if err := commit(); err != nil {
				return err
			}
			publish()
			return nil
		})
	})
	if errors.Is(err, storage.ErrEmergencyActive) || errors.Is(err, storage.ErrEmergencySites) {
		return nil, bad(err.Error())
	}
	if err != nil {
		return nil, err
	}
	if status.Active && settings.AlertEnabled && settings.AlertWebhookURL != "" {
		message := fmt.Sprintf("墨关 MoGate 已开启紧急防护\n操作员 %.96q · %d 个站点\n%s", status.ActivatedBy, len(status.SiteIDs), status.ActivatedAt)
		go func() {
			if err := sendWebhook(context.Background(), settings, message); err != nil {
				log.Printf("emergency webhook: %v", err)
			}
		}()
	}
	return status, nil
}
