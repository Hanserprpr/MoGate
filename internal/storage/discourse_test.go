package storage

import (
	"slices"
	"strings"
	"testing"

	"mogate/internal/model"
)

func TestDiscourseUpgrade(t *testing.T) {
	s := openStore(t, t.TempDir())
	if _, err := s.db.Exec("DELETE FROM presets WHERE id=?", model.DiscoursePreset); err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{false, true} {
		items, err := s.Presets()
		check(t, err)
		count := 0
		for _, v := range items {
			if v.ID != model.DiscoursePreset {
				continue
			}
			count++
			if v.Enabled != enabled || enabled && v.SiteID != "forum" || len(v.ExcludedRules) != 0 {
				t.Fatal(v)
			}
			if !slices.Contains(v.Paths, "POST /message-bus/:id/poll") || !strings.Contains(v.Description, "Cookie") ||
				!slices.Contains(v.Paths, "GET /auth/google_oauth2/callback") || !strings.Contains(v.Description, "Google") {
				t.Fatalf("outdated preset: %+v", v)
			}
			v.Description, v.Paths = "legacy", []string{"POST /posts"}
			v.Enabled = true
			v.SiteID = "forum"
			check(t, s.SavePreset(v))
		}
		if count != 1 {
			t.Fatalf("found %d presets", count)
		}
	}
}
