package authgate

import (
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"mogate/internal/model"
)

func TestSignedCookieRevisionAndExpiry(t *testing.T) {
	site := model.Site{ID: "one", AuthGate: model.AuthGateConfig{Username: "guest", PasswordHash: "revision1", TTLSec: 3600}}
	value := signed(site, strconv.FormatInt(time.Now().Unix()+3600, 10))
	if !valid(site, value) || valid(site, value+"x") || valid(site, signed(site, "1")) {
		t.Fatal("invalid signature or expiry handling")
	}
	for _, change := range []func(*model.Site){
		func(s *model.Site) { s.ID = "two" },
		func(s *model.Site) { s.AuthGate.Username = "new-user" },
		func(s *model.Site) { s.AuthGate.PasswordHash = "revision2" },
		func(s *model.Site) { s.AuthGate.TTLSec = 120 },
	} {
		modified := site
		change(&modified)
		if valid(modified, value) {
			t.Fatal("reused cookie after revision")
		}
	}
}

func TestLoginThrottlingAndSafeRedirect(t *testing.T) {
	for _, raw := range []string{"https://other.local", "//other.local", "/%2fother.local", "/%5cother.local", "/bad%0apath"} {
		if localTarget(raw) != "/" {
			t.Fatalf("allowed %q", raw)
		}
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte("password"), bcrypt.MinCost)
	s := model.Site{ID: model.NewID("gate"), AuthGate: model.AuthGateConfig{Enabled: true, Username: "guest", PasswordHash: string(hash)}}
	model.NormalizeSite(&s)
	for i := 0; i < 7; i++ {
		req := httptest.NewRequest("POST", "https://local"+login, strings.NewReader("username=guest&password=wrong"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		Handle(w, req, s, "192.0.2.1", "linear")
		if i == 6 && w.Code != 429 || i == 0 && w.Code != 401 {
			t.Fatalf("attempt %d: %d", i, w.Code)
		}
	}
}
