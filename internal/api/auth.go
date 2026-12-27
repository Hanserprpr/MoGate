package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
	"mogate/internal/model"
	"mogate/internal/storage"
)

const (
	maxStreamTickets        = 1024
	maxStreamTicketsPerUser = 16
	maxRevokedSessions      = 16384
	sessionLifetime         = 24 * time.Hour
)

type authClaims struct {
	Revision string `json:"rev"`
	// JWT iat has second precision. A 2FA or role change can be reversed
	// within that second, restoring the original revision.
	IssuedNS int64 `json:"iat_ns"`
	jwt.RegisteredClaims
}

type session struct {
	username, id, revision string
	issuedNS               int64
	expiresAt              time.Time
}

type streamGrant struct {
	session
	issuedAt  time.Time
	expiresAt time.Time
}

type authKey struct{}
type authContext struct {
	user model.User
	session
}

func withAuth(r *http.Request, auth authContext) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), authKey{}, auth))
}
func currentAuth(r *http.Request) authContext { return r.Context().Value(authKey{}).(authContext) }
func currentUser(r *http.Request) model.User  { return currentAuth(r).user }
func currentSessionID(r *http.Request) string { return currentAuth(r).id }

func revision(u model.User) string {
	sum := sha256.Sum256([]byte(u.PasswordHash + "\x00" + u.TOTPSecret + "\x00" + strconv.FormatBool(u.TOTPEnabled) + "\x00" + u.Role))
	return hex.EncodeToString(sum[:])
}

func randomID() string {
	var b [32]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (s *Server) login(r *http.Request) (any, error) {
	var req model.Login
	err := decode(r, &req)
	if actor, ok := r.Context().Value(loginAuditKey{}).(*string); ok {
		*actor = req.Username
	}
	if err != nil {
		return nil, err
	}
	return s.checkLogin(s.proxy.ClientIP(r), req, func() (any, error) {
		now := time.Now().UTC()
		u, err := s.Store.User(req.Username)
		if err != nil || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.Password)) != nil {
			return nil, unauthorized
		}
		if u.TOTPEnabled {
			if req.TOTPCode == "" {
				return map[string]bool{"requires_2fa": true}, nil
			}
			if !validTOTP(u.TOTPSecret, req.TOTPCode, now) {
				return nil, unauthorized
			}
		}
		return s.loginResult(u, now)
	})
}

func (s *Server) loginResult(u model.User, now time.Time) (model.LoginResult, error) {
	exp := now.Add(sessionLifetime).Truncate(time.Second)
	claims := authClaims{
		Revision: revision(u), IssuedNS: now.UnixNano(),
		RegisteredClaims: jwt.RegisteredClaims{
			Subject: u.Username, Issuer: "mogate", ID: randomID(),
			IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(exp),
		},
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(s.secret)
	return model.LoginResult{Token: token, ExpiresAt: exp, User: u}, err
}

func (s *Server) authenticate(r *http.Request) (authContext, error) {
	if r.Method == "GET" && r.URL.Path == "/api/v1/events/stream" {
		q := r.URL.Query()
		if q.Has("token") {
			return authContext{}, unauthorized
		}
		if tickets, ok := q["ticket"]; ok {
			if len(tickets) != 1 || r.Header.Get("Authorization") != "" {
				return authContext{}, unauthorized
			}
			return s.consumeTicket(tickets[0])
		}
	}
	scheme, raw, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return authContext{}, unauthorized
	}
	claims := new(authClaims)
	token, err := jwt.ParseWithClaims(raw, claims, func(*jwt.Token) (any, error) { return s.secret, nil },
		jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired(), jwt.WithIssuer("mogate"))
	if err != nil || !token.Valid || claims.ID == "" || claims.Subject == "" {
		return authContext{}, unauthorized
	}
	return s.resolveSession(session{
		username: claims.Subject, id: claims.ID, revision: claims.Revision,
		issuedNS: claims.IssuedNS, expiresAt: claims.ExpiresAt.Time,
	})
}

func (s *Server) resolveSession(sess session) (authContext, error) {
	u, err := s.Store.User(sess.username)
	if err != nil || sess.revision != revision(u) || !s.sessionValid(sess) {
		return authContext{}, unauthorized
	}
	if now := time.Now(); now.Before(s.revocationsOnDiskUntil) {
		if revoked, err := s.Store.IsSessionRevoked(sess.id, now); err != nil || revoked {
			return authContext{}, unauthorized
		}
	}
	return authContext{user: u, session: sess}, nil
}

func (s *Server) sessionValid(sess session) bool {
	s.sessionMu.Lock()
	defer s.sessionMu.Unlock()
	return s.sessionValidLocked(sess, time.Now())
}

func (s *Server) sessionValidLocked(sess session, now time.Time) bool {
	if !now.Before(s.nextSessionGC) {
		s.sweepSessionsLocked(now)
	}
	_, revoked := s.revokedSessions[sess.id]
	return !revoked && now.Before(sess.expiresAt) && sess.issuedNS >= s.userCutoffs[sess.username]
}

func (s *Server) sweepSessionsLocked(now time.Time) {
	maps.DeleteFunc(s.revokedSessions, func(_ string, exp time.Time) bool { return !now.Before(exp) })
	oldest := now.Add(-sessionLifetime).UnixNano()
	maps.DeleteFunc(s.userCutoffs, func(_ string, cutoff int64) bool { return cutoff <= oldest })
	s.nextSessionGC = now.Add(time.Minute)
}

func (s *Server) sweepTicketsLocked(now time.Time) {
	maps.DeleteFunc(s.streamTickets, func(_ string, grant streamGrant) bool { return !now.Before(grant.expiresAt) })
}

func (s *Server) streamTicket(r *http.Request) (any, error) {
	auth := currentAuth(r)
	key := randomID()
	s.sessionMu.Lock()
	defer s.sessionMu.Unlock()
	now := time.Now().UTC()
	if auth.user.MustChangePassword || !s.sessionValidLocked(auth.session, now) {
		return nil, unauthorized
	}
	s.sweepTicketsLocked(now)
	var oldest string
	count := 0
	for k, grant := range s.streamTickets {
		if grant.username == auth.username {
			count++
			if oldest == "" || grant.issuedAt.Before(s.streamTickets[oldest].issuedAt) {
				oldest = k
			}
		}
	}
	if count >= maxStreamTicketsPerUser {
		delete(s.streamTickets, oldest)
	}
	if len(s.streamTickets) >= maxStreamTickets {
		return nil, &clientError{http.StatusTooManyRequests, "too many outstanding stream tickets"}
	}
	exp := now.Add(30 * time.Second)
	if auth.expiresAt.Before(exp) {
		exp = auth.expiresAt
	}
	s.streamTickets[key] = streamGrant{session: auth.session, issuedAt: now, expiresAt: exp}
	return map[string]any{"ticket": key, "expires_at": exp}, nil
}

func (s *Server) consumeTicket(key string) (authContext, error) {
	s.sessionMu.Lock()
	s.sweepTicketsLocked(time.Now())
	grant, ok := s.streamTickets[key]
	delete(s.streamTickets, key)
	s.sessionMu.Unlock()
	if !ok {
		return authContext{}, unauthorized
	}
	auth, err := s.resolveSession(grant.session)
	if err != nil || auth.user.MustChangePassword {
		return authContext{}, unauthorized
	}
	return auth, nil
}

func (s *Server) logout(r *http.Request) (any, error) {
	auth := currentAuth(r)
	// Persist even when the in-memory table is full. Keep SQLite I/O outside
	// the session lock so a busy writer doesn't block every authentication.
	err := s.Store.RevokeSession(auth.id, auth.expiresAt)
	s.sessionMu.Lock()
	defer s.sessionMu.Unlock()
	now := time.Now()
	if len(s.revokedSessions) >= maxRevokedSessions {
		s.sweepSessionsLocked(now)
	}
	if len(s.revokedSessions) >= maxRevokedSessions {
		// Never evict a live revocation or refuse logout. At capacity,
		// sign this account out on all devices instead.
		s.revokeUserLocked(auth.username, now)
	} else {
		s.revokedSessions[auth.id] = auth.expiresAt
		maps.DeleteFunc(s.streamTickets, func(_ string, g streamGrant) bool { return g.id == auth.id })
		s.Hub.DisconnectSession(auth.id)
	}
	if err != nil {
		return nil, err
	}
	return map[string]bool{"logged_out": true}, nil
}

func (s *Server) revokeUserStreams(username string) {
	s.sessionMu.Lock()
	defer s.sessionMu.Unlock()
	s.revokeUserLocked(username, time.Now())
}

func (s *Server) revokeUserLocked(username string, now time.Time) {
	s.userCutoffs[username] = now.UnixNano()
	maps.DeleteFunc(s.streamTickets, func(_ string, g streamGrant) bool { return g.username == username })
	s.Hub.DisconnectUser(username)
}

func (s *Server) password(r *http.Request) (any, error) {
	var req model.PasswordChange
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if utf8.RuneCountInString(req.NewPassword) < 8 || len(req.NewPassword) > 72 {
		return nil, bad("新密码至少 8 个字符，最多 72 字节")
	}
	u := currentUser(r)
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.OldPassword)) != nil {
		return nil, unauthorized
	}
	if req.NewPassword == req.OldPassword {
		return nil, bad("新密码不能与当前密码相同")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}
	// Credential verification can outlast a logout or a concurrent user edit.
	s.write.Lock()
	defer s.write.Unlock()
	if _, err := s.resolveSession(currentAuth(r).session); err != nil {
		return nil, err
	}
	if err := s.Store.UpdatePassword(u, string(hash)); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, unauthorized
		}
		return nil, err
	}
	_ = os.Remove(filepath.Join(s.Store.DataDir(), "initial-admin-password"))
	s.revokeUserStreams(u.Username)
	u.PasswordHash, u.MustChangePassword = string(hash), false
	return s.loginResult(u, time.Now().UTC())
}
