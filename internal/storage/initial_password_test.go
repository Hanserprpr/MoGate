package storage

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestGeneratedAdminPassword(t *testing.T) {
	t.Setenv("MOGATE_ADMIN_PASSWORD", "")
	seen := map[string]bool{}
	for range 3 {
		dir := t.TempDir()
		s := openStore(t, dir)
		password := s.InitialPassword
		if !s.FirstRun || len(password) != 16 || seen[password] || strings.ContainsAny(password, "0O1lI") {
			t.Fatal("invalid or repeated initial password")
		}
		seen[password] = true
		for _, class := range []string{"ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz", "23456789", "!@#$%^*_-"} {
			if !strings.ContainsAny(password, class) {
				t.Fatal("missing password character class")
			}
		}
		u, err := s.User("admin")
		check(t, err)
		if !u.MustChangePassword {
			t.Fatal("missing forced change flag")
		}
		check(t, bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)))
		for _, suffix := range []string{"", "-wal", "-shm"} {
			data, err := os.ReadFile(s.path + suffix)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			if bytes.Contains(data, []byte(password)) {
				t.Fatal("plaintext password persisted")
			}
		}
		check(t, s.Close())
		reopened := openStore(t, dir)
		saved, err := reopened.User("admin")
		check(t, err)
		if reopened.FirstRun || reopened.InitialPassword != "" || saved != u {
			t.Fatal("credentials changed or reissued on reopen")
		}
	}
}

func TestProvidedAdminPassword(t *testing.T) {
	dir := t.TempDir()
	for _, password := range []string{"short", strings.Repeat("x", 73)} {
		t.Setenv("MOGATE_ADMIN_PASSWORD", password)
		if s, err := Open(dir); err == nil {
			s.Close()
			t.Fatal("invalid password accepted")
		}
	}
	for _, password := range []string{"12345678", strings.Repeat("密", 24)} {
		t.Setenv("MOGATE_ADMIN_PASSWORD", password)
		s := openStore(t, dir)
		u, err := s.User("admin")
		check(t, err)
		if !s.FirstRun || s.InitialPassword != "" || u.MustChangePassword {
			t.Fatal("custom password treated as generated")
		}
		check(t, bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)))
		check(t, s.UpdatePassword(u, "replacement"))
		if !errors.Is(s.UpdatePassword(u, "stale"), ErrNotFound) {
			t.Fatal("stale password change overwrote reset")
		}
		dir = t.TempDir()
	}
}
