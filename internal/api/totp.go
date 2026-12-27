package api

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // Required for RFC 6238's default SHA-1 profile.
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"golang.org/x/crypto/bcrypt"
)

var totpEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func totp(key []byte, counter int64) string {
	b := binary.BigEndian.AppendUint64(nil, uint64(counter))
	h := hmac.New(sha1.New, key)
	h.Write(b)
	sum := h.Sum(nil)
	offset := sum[len(sum)-1] & 15
	n := binary.BigEndian.Uint32(sum[offset:]) & 0x7fffffff
	return fmt.Sprintf("%06d", n%1000000)
}

func validTOTP(secret, code string, now time.Time) bool {
	if now.Unix() < 0 || len(code) != 6 || len(secret) != 32 {
		return false
	}
	key, err := totpEncoding.DecodeString(secret)
	if err != nil {
		return false
	}
	ok := 0
	for shift := int64(-1); shift <= 1; shift++ {
		ok |= subtle.ConstantTimeCompare([]byte(code), []byte(totp(key, now.Unix()/30+shift)))
	}
	return ok == 1
}

func (s *Server) setupTOTP(r *http.Request) (any, error) {
	u := currentUser(r)
	if u.TOTPEnabled {
		return nil, bad("2FA already enabled")
	}
	var key [20]byte
	rand.Read(key[:])
	secret := totpEncoding.EncodeToString(key[:])
	uri := "otpauth://totp/MoGate:" + url.PathEscape(u.Username) + "?secret=" + secret + "&issuer=MoGate&digits=6&period=30"
	svg, err := qrSVG(uri)
	if err != nil {
		return nil, bad(err.Error())
	}
	return map[string]string{"secret": secret, "otpauth_url": uri, "qr_svg": svg}, nil
}

func (s *Server) enableTOTP(r *http.Request) (any, error) {
	var req struct {
		Secret string `json:"secret"`
		Code   string `json:"code"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	u := currentUser(r)
	if u.TOTPEnabled {
		return nil, bad("2FA already enabled")
	}
	if !validTOTP(req.Secret, req.Code, time.Now()) {
		return nil, bad("invalid TOTP secret or code")
	}
	return s.changeTOTP(r, req.Secret)
}

func (s *Server) disableTOTP(r *http.Request) (any, error) {
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	u := currentUser(r)
	if !u.TOTPEnabled || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.Password)) != nil || !validTOTP(u.TOTPSecret, req.Code, time.Now()) {
		return nil, unauthorized
	}
	return s.changeTOTP(r, "")
}

func (s *Server) changeTOTP(r *http.Request, secret string) (any, error) {
	s.write.Lock()
	defer s.write.Unlock()
	auth, err := s.resolveSession(currentAuth(r).session)
	if err != nil {
		return nil, err
	}
	u := auth.user
	if err := s.Store.SetTOTP(u, secret); err != nil {
		return nil, err
	}
	u.TOTPSecret, u.TOTPEnabled = secret, secret != ""
	s.revokeUserStreams(u.Username)
	res, err := s.loginResult(u, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	return map[string]any{"enabled": u.TOTPEnabled, "token": res.Token, "expires_at": res.ExpiresAt, "user": res.User}, nil
}
