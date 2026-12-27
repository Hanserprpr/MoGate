package storage

import (
	"errors"
	"testing"
	"time"

	"mogate/internal/model"
)

func TestImportFleetSitesRollback(t *testing.T) {
	db := openStore(t, t.TempDir())
	now := time.Now().UTC()
	check(t, db.CreateFleetJoinToken(model.FleetJoinToken{ID: "token", TokenHash: "secret", ExpiresAt: now.Add(time.Minute)}))
	id := "node-one"
	rev, err := db.ConsumeFleetJoinToken("secret", now, model.FleetNode{ID: id, TokenHash: "node-secret"})
	check(t, err)
	before, err := db.Sites()
	check(t, err)
	in := model.FleetImportRequest{Sites: []model.Site{
		{Name: "site", NodeID: id, Domains: []string{"example.test"}, ListenPort: 8081},
		{Name: "site-two", NodeID: id, Domains: []string{"example.test"}, ListenPort: 8082},
	}}
	_, err = db.db.Exec(`INSERT INTO emergency_state(id,data) VALUES('active','{"active":true}')`)
	check(t, err)
	if _, err := db.ImportFleetSites(id, in, "local"); !errors.Is(err, ErrEmergencyActive) {
		t.Fatal("emergency protection", err)
	}
	_, err = db.db.Exec("DELETE FROM emergency_state")
	check(t, err)
	_, err = db.db.Exec(`CREATE TRIGGER fail_audit BEFORE INSERT ON audit_logs BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END`)
	check(t, err)
	if _, err := db.ImportFleetSites(id, in, "local"); err == nil {
		t.Fatal("audit failure did not abort import")
	}
	after, err := db.Sites()
	check(t, err)
	current, err := db.PolicyRevision()
	check(t, err)
	if len(after) != len(before) || current != rev {
		t.Fatal("partial commit after failed audit")
	}
	_, err = db.db.Exec("DROP TRIGGER fail_audit")
	check(t, err)
	out, err := db.ImportFleetSites(id, in, "local")
	check(t, err)
	if out.Imported != 2 || out.PolicyRevision != rev+1 {
		t.Fatal("batch should bump policy exactly once", out)
	}
}
