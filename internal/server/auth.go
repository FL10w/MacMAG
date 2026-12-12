package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/FL10w/MacMAG/internal/storage"
	"golang.org/x/crypto/bcrypt"
)

const (
	maxAuthBody        = 16 * 1024
	maxPasswordBytes   = 72
	tokenBytes         = 32
	invalidCredentials = "invalid login or password"
	dummyPasswordHash  = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
)

var ErrUnauthorized = errors.New("unauthorized")

type credentials struct {
	Login    string `json:"login"`
	Password string `json:"password"`
}

func readCredentials(w http.ResponseWriter, r *http.Request) (credentials, bool) {
	var input credentials
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAuthBody))
	if err != nil || !utf8.Valid(body) || json.Unmarshal(body, &input) != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return credentials{}, false
	}
	if strings.TrimSpace(input.Login) == "" || strings.TrimSpace(input.Password) == "" {
		http.Error(w, "login and password are required", http.StatusBadRequest)
		return credentials{}, false
	}
	return input, true
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	input, ok := readCredentials(w, r)
	if !ok {
		return
	}
	if len(input.Password) > maxPasswordBytes {
		http.Error(w, "password must be at most 72 bytes", http.StatusBadRequest)
		return
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(input.Password), bcrypt.DefaultCost)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if err := s.store.CreateUser(r.Context(), input.Login, hash); err != nil {
		if errors.Is(err, storage.ErrLoginTaken) {
			http.Error(w, "login already taken", http.StatusConflict)
			return
		}
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	input, ok := readCredentials(w, r)
	if !ok {
		return
	}
	if len(input.Password) > maxPasswordBytes {
		http.Error(w, invalidCredentials, http.StatusUnauthorized)
		return
	}

	userID, hash, lookupErr := s.store.UserByLogin(r.Context(), input.Login)
	if errors.Is(lookupErr, sql.ErrNoRows) {
		hash = []byte(dummyPasswordHash)
	} else if lookupErr != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if bcrypt.CompareHashAndPassword(hash, []byte(input.Password)) != nil || lookupErr != nil {
		http.Error(w, invalidCredentials, http.StatusUnauthorized)
		return
	}

	var random [tokenBytes]byte
	if _, err := rand.Read(random[:]); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	token := base64.RawURLEncoding.EncodeToString(random[:])
	if err := s.store.CreateSession(r.Context(), userID, sha256.Sum256([]byte(token))); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(struct {
		Token string `json:"token"`
	}{Token: token})
}

func (s *Server) UserIDFromAuthorization(ctx context.Context, authorization string) (int64, error) {
	parts := strings.Fields(authorization)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return 0, ErrUnauthorized
	}
	if len(parts[1]) != base64.RawURLEncoding.EncodedLen(tokenBytes) {
		return 0, ErrUnauthorized
	}
	if _, err := base64.RawURLEncoding.Strict().DecodeString(parts[1]); err != nil {
		return 0, ErrUnauthorized
	}
	userID, err := s.store.UserIDByTokenHash(ctx, sha256.Sum256([]byte(parts[1])))
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrUnauthorized
	}
	return userID, err
}
