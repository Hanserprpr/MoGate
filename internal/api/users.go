package api

import (
	"errors"
	"net/http"
	"regexp"

	"golang.org/x/crypto/bcrypt"
	"mogate/internal/storage"
)

var usernamePattern = regexp.MustCompile(`^[\pL\pN_][\pL\pN_.@-]{0,63}$`)

func (s *Server) users(r *http.Request) (any, error) {
	if r.Method == "GET" {
		return items(s.Store.Users())
	}
	name := r.PathValue("username")
	var req struct {
		Username string `json:"username"`
		Role     string `json:"role"`
		Password string `json:"password"`
	}
	var hash []byte
	var err error
	if r.Method != "DELETE" {
		if err = decode(r, &req); err != nil {
			return nil, err
		}
		if r.Method == "POST" {
			name = req.Username
		}
		if !usernamePattern.MatchString(name) {
			return nil, bad("invalid username")
		}
		if req.Role != "" || r.Method == "POST" {
			switch req.Role {
			case "admin", "operator", "auditor":
			default:
				return nil, bad("invalid role")
			}
		}
		if req.Password != "" || r.Method == "POST" {
			if len(req.Password) < 8 || len(req.Password) > 72 {
				return nil, bad("password must be 8-72 bytes")
			}
			hash, err = bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
			if err != nil {
				return nil, err
			}
		} else if req.Role == "" {
			return nil, bad("role or password required")
		}
	}
	s.write.Lock()
	defer s.write.Unlock()
	// A concurrent demotion or password reset may have committed during bcrypt.
	if actor, e := s.resolveSession(currentAuth(r).session); e != nil || actor.user.Role != "admin" {
		return nil, unauthorized
	}
	if r.Method == "POST" {
		err = s.Store.CreateUser(name, req.Role, string(hash))
	} else {
		err = s.Store.ChangeUser(name, req.Role, string(hash), r.Method == "DELETE")
		if err == nil {
			s.revokeUserStreams(name)
		}
	}
	if errors.Is(err, storage.ErrLastAdmin) || errors.Is(err, storage.ErrDuplicateUser) {
		return nil, bad(err.Error())
	}
	return map[string]string{"username": name}, err
}
