package storage

import (
	"math"
	"strings"
	"testing"
)

func TestAuditPersistenceAndFilters(t *testing.T) {
	dir := t.TempDir()
	s := openStore(t, dir)
	for _, entry := range []AuditLog{
		{Username: "admin", Action: "auth.login", Status: "success", ClientIP: "192.0.2.1"},
		{Username: "user_one", Action: "auth.login", Status: "failed", ClientIP: "2001:db8::1"},
		{Username: "admin", Action: "site.update", Target: "测试 100%", Detail: "mode=observe", Status: "success"},
	} {
		check(t, s.RecordAudit(entry))
	}
	check(t, s.Close())
	s = openStore(t, dir)
	page, err := s.AuditLogs(2, 1, "auth.login", "")
	check(t, err)
	if page.Total != 2 || page.Page != 2 || page.PageSize != 1 || len(page.Items) != 1 {
		t.Fatal(page)
	}
	item := page.Items[0]
	if !strings.HasPrefix(item.ID, "aud-") || item.Timestamp.IsZero() || item.Username != "admin" || item.ClientIP != "192.0.2.1" {
		t.Fatal(item)
	}
	for _, q := range []string{"_", "%", "测试", "OBSERVE", "2001:db8::1", "failed"} {
		page, err = s.AuditLogs(1, 20, "", q)
		check(t, err)
		if page.Total != 1 {
			t.Errorf("%s: %+v", q, page)
		}
	}
	page, err = s.AuditLogs(math.MaxInt, math.MaxInt, "", "")
	check(t, err)
	if page.Total != 3 || page.Items == nil || len(page.Items) != 0 || page.PageSize != 500 {
		t.Fatal(page)
	}
}
