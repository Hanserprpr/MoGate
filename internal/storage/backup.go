package storage

import "mogate/internal/model"

// ReplaceConfig persists the entire validated, merge-resolved policy as one
// transaction. Only the settings document is replaced in system_settings:
// the JWT signing key and the rest of the local identity stay on this host.
func (s *Store) ReplaceConfig(policy model.Policy, settings model.Settings) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for _, table := range []string{"ip_rules", "cc_rules", "custom_rules", "coraza_groups", "sites", "engine_configs"} {
		if _, err := tx.Exec("DELETE FROM " + table); err != nil {
			return err
		}
	}
	for _, site := range policy.Sites {
		if err := saveSite(tx, site); err != nil {
			return err
		}
	}
	for _, v := range policy.Schemas {
		if err := put(tx, "api_schemas", v.SiteID, v); err != nil {
			return err
		}
	}
	for _, v := range policy.Presets {
		if err := put(tx, "presets", v.ID, v); err != nil {
			return err
		}
	}
	if policy.Patches != nil {
		if _, err := tx.Exec("DELETE FROM virtual_patches"); err != nil {
			return err
		}
		for _, v := range policy.Patches {
			if err := put(tx, "virtual_patches", v.ID, v); err != nil {
				return err
			}
		}
	}
	for _, rule := range policy.IPRules {
		if err := put(tx, "ip_rules", rule.ID, rule); err != nil {
			return err
		}
	}
	for _, rule := range policy.CCRules {
		if err := put(tx, "cc_rules", rule.ID, rule); err != nil {
			return err
		}
	}
	for _, rule := range policy.CustomRules {
		if err := put(tx, "custom_rules", rule.ID, rule); err != nil {
			return err
		}
	}
	for _, group := range policy.Groups {
		group.Hits24h = 0
		if err := put(tx, "coraza_groups", group.ID, group); err != nil {
			return err
		}
	}
	for name, config := range map[string]any{
		"coraza": policy.Coraza, "crowdsec": policy.CrowdSec, "openappsec": policy.OpenAppSec,
		"semantic": policy.Semantic, "cc": policy.CC, "geo": policy.Geo,
	} {
		if err := put(tx, "engine_configs", name, config); err != nil {
			return err
		}
	}
	model.NormalizeSettings(&settings)
	if err := put(tx, "system_settings", "settings", settings); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.SetAggregateWindow(settings.EventAggregateWindowSec)
	return nil
}
