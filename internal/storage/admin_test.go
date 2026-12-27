package storage

import (
	"testing"

	"mogate/internal/model"
)

func TestLocalAdminRollbackOnAuditFailure(t *testing.T) {
	db := openStore(t, t.TempDir())
	before, err := db.User("admin")
	check(t, err)
	_, err = db.db.Exec(`CREATE TRIGGER fail_audit BEFORE INSERT ON audit_logs
		BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END`)
	check(t, err)
	if err := db.ResetAdminPassword("replacement"); err == nil {
		t.Fatal("expected failed audit to abort password reset")
	}
	after, err := db.User("admin")
	check(t, err)
	if before.PasswordHash != after.PasswordHash {
		t.Fatal("password changed without audit")
	}
	if err := EditEngine(db, "crowdsec", func(c *model.CrowdSecConfig) error {
		c.Enabled = true
		return nil
	}); err == nil {
		t.Fatal("expected failed audit to abort configuration")
	}
	var cfg model.CrowdSecConfig
	check(t, db.Engine("crowdsec", &cfg))
	if cfg.Enabled {
		t.Fatal("configuration changed without audit")
	}
}
