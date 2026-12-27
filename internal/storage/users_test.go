package storage

import (
	"errors"
	"testing"
)

func TestConcurrentLastAdminGuard(t *testing.T) {
	s := openStore(t, t.TempDir())
	check(t, s.CreateUser("second", "admin", "hash"))
	start := make(chan struct{})
	results := make(chan error, 2)
	go func() { <-start; results <- s.ChangeUser("admin", "", "", true) }()
	go func() { <-start; results <- s.ChangeUser("second", "auditor", "", false) }()
	close(start)
	var blocked int
	for range 2 {
		err := <-results
		if errors.Is(err, ErrLastAdmin) {
			blocked++
		} else {
			check(t, err)
		}
	}
	users, err := s.Users()
	check(t, err)
	admins := 0
	for _, u := range users {
		if u.Role == "admin" {
			admins++
		}
	}
	if blocked != 1 || admins != 1 {
		t.Fatalf("guard blocked %d mutations, %d admins remain", blocked, admins)
	}
}
