package auth_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FL10w/MacMAG/internal/server"
	"github.com/FL10w/MacMAG/internal/storage"
	"golang.org/x/crypto/bcrypt"
)

const (
	registerPath = "/auth/register"
	loginPath    = "/auth/login"
	credentials  = `{"login":"alice","password":"test-password"}`
)

func openStore(t *testing.T, path string) *storage.Store {
	t.Helper()
	store, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	return store
}

func post(handler http.Handler, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	return resp
}

func requireStatus(t *testing.T, resp *httptest.ResponseRecorder, want int) {
	t.Helper()
	if resp.Code != want {
		t.Fatalf("HTTP status = %d, want %d", resp.Code, want)
	}
}

func loginToken(t *testing.T, handler http.Handler, body string) string {
	t.Helper()
	resp := post(handler, loginPath, body)
	requireStatus(t, resp, http.StatusOK)
	contentType, _, err := mime.ParseMediaType(resp.Header().Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		t.Fatal("login did not return JSON")
	}
	var result struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &result); err != nil {
		t.Fatal("login returned invalid JSON")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(result.Token)
	if err != nil || len(raw) != 32 {
		t.Fatal("token is not 32 bytes encoded in Base64URL")
	}
	return result.Token
}

func TestRegisterAndLogin(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "data", "macmag.db")
	store := openStore(t, dbPath)
	handler := server.New(store)
	requireStatus(t, post(handler, registerPath, credentials), http.StatusCreated)
	requireStatus(t, post(handler, registerPath, credentials), http.StatusConflict)

	ctx := context.Background()
	userID, hash, err := store.UserByLogin(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := bcrypt.CompareHashAndPassword(hash, []byte("test-password")); err != nil {
		t.Fatal("stored password does not match a bcrypt hash of the registered password")
	}

	token := loginToken(t, handler, credentials)
	for _, scheme := range []string{"Bearer", "bearer"} {
		got, err := handler.UserIDFromAuthorization(ctx, scheme+" "+token)
		if err != nil || got != userID {
			t.Fatalf("user ID from Authorization = %d, err = %v, want %d", got, err, userID)
		}
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var storedHash []byte
	var storedID int64
	if err := db.QueryRowContext(ctx, "SELECT token_hash, user_id FROM sessions").Scan(&storedHash, &storedID); err != nil {
		t.Fatal(err)
	}
	expectedHash := sha256.Sum256([]byte(token))
	if storedID != userID || !bytes.Equal(storedHash, expectedHash[:]) {
		t.Fatal("session does not store the token's SHA-256 digest and user ID")
	}

	unknownToken := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, authorization := range []string{"", "Basic " + token, "Bearer", "Bearer invalid", "Bearer " + unknownToken} {
		if _, err := handler.UserIDFromAuthorization(ctx, authorization); !errors.Is(err, server.ErrUnauthorized) {
			t.Fatal("invalid Authorization header was not rejected as unauthorized")
		}
	}
}

func TestAuthRejectsInvalidRequests(t *testing.T) {
	handler := server.New(openStore(t, filepath.Join(t.TempDir(), "macmag.db")))
	for _, route := range []struct{ name, path string }{{"Register", registerPath}, {"Login", loginPath}} {
		t.Run(route.name, func(t *testing.T) {
			for _, tc := range []struct{ name, body string }{
				{"EmptyBody", ""},
				{"Malformed", `{"login":`},
				{"InvalidUTF8", "{\"login\":\"\xff\",\"password\":\"test-password\"}"},
				{"MissingField", `{"login":"alice"}`},
				{"EmptyLogin", `{"login":"","password":"test-password"}`},
				{"EmptyPassword", `{"login":"alice","password":""}`},
				{"WrongType", `{"login":"alice","password":1}`},
				{"TrailingJSON", credentials + ` {}`},
			} {
				t.Run(tc.name, func(t *testing.T) {
					requireStatus(t, post(handler, route.path, tc.body), http.StatusBadRequest)
				})
			}
		})
	}
}

func TestLoginRejectsInvalidCredentials(t *testing.T) {
	handler := server.New(openStore(t, filepath.Join(t.TempDir(), "macmag.db")))
	requireStatus(t, post(handler, registerPath, credentials), http.StatusCreated)
	unknown := post(handler, loginPath, `{"login":"missing","password":"test-password"}`)
	wrong := post(handler, loginPath, `{"login":"alice","password":"wrong-password"}`)
	requireStatus(t, unknown, http.StatusUnauthorized)
	requireStatus(t, wrong, http.StatusUnauthorized)
	if !bytes.Equal(unknown.Body.Bytes(), wrong.Body.Bytes()) {
		t.Fatal("unknown login and incorrect password returned different responses")
	}
}

func TestBcryptPasswordLengthBoundary(t *testing.T) {
	handler := server.New(openStore(t, filepath.Join(t.TempDir(), "macmag.db")))
	password := strings.Repeat("a", 72)
	validBody := `{"login":"alice","password":"` + password + `"}`
	longBody := `{"login":"alice","password":"` + password + `b"}`
	requireStatus(t, post(handler, registerPath, longBody), http.StatusBadRequest)
	requireStatus(t, post(handler, registerPath, validBody), http.StatusCreated)
	requireStatus(t, post(handler, loginPath, longBody), http.StatusUnauthorized)
}

func TestAccountSurvivesRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "macmag.db")
	var token string
	var userID int64
	ctx := context.Background()
	if !t.Run("BeforeRestart", func(t *testing.T) {
		handler := server.New(openStore(t, dbPath))
		requireStatus(t, post(handler, registerPath, credentials), http.StatusCreated)
		token = loginToken(t, handler, credentials)
		var err error
		userID, err = handler.UserIDFromAuthorization(ctx, "Bearer "+token)
		if err != nil {
			t.Fatal(err)
		}
	}) {
		return
	}
	t.Run("AfterRestart", func(t *testing.T) {
		handler := server.New(openStore(t, dbPath))
		requireStatus(t, post(handler, registerPath, credentials), http.StatusConflict)
		newToken := loginToken(t, handler, credentials)
		if newToken == token {
			t.Fatal("two logins returned the same token")
		}
		for _, sessionToken := range []string{token, newToken} {
			got, err := handler.UserIDFromAuthorization(ctx, "Bearer "+sessionToken)
			if err != nil || got != userID {
				t.Fatalf("user ID after restart = %d, err = %v, want %d", got, err, userID)
			}
		}
	})
}

func TestConcurrentRegistration(t *testing.T) {
	handler := server.New(openStore(t, filepath.Join(t.TempDir(), "macmag.db")))
	ready := make(chan struct{}, 2)
	start := make(chan struct{})
	statuses := make(chan int, 2)
	for i := 0; i < 2; i++ {
		go func() {
			ready <- struct{}{}
			<-start
			statuses <- post(handler, registerPath, credentials).Code
		}()
	}
	<-ready
	<-ready
	close(start)
	first, second := <-statuses, <-statuses
	if !((first == http.StatusCreated && second == http.StatusConflict) ||
		(first == http.StatusConflict && second == http.StatusCreated)) {
		t.Fatalf("concurrent registration statuses = %d and %d, want 201 and 409", first, second)
	}
}
