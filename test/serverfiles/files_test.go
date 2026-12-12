package serverfiles_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/FL10w/MacMAG/internal/server"
	"github.com/FL10w/MacMAG/internal/storage"
)

const fileURL = "/files/report.enc"

type fileInfo struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}

func newFileServer(t *testing.T) http.Handler {
	t.Helper()
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "macmag.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	return server.NewWithFileRoot(store, filepath.Join(dir, "files"))
}

func request(handler http.Handler, method, path, token string, body io.Reader) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, body)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/octet-stream")
		if strings.HasPrefix(path, "/auth/") {
			req.Header.Set("Content-Type", "application/json")
		}
	}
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

func userToken(t *testing.T, handler http.Handler, login string) string {
	t.Helper()
	body, err := json.Marshal(map[string]string{"login": login, "password": "files-test-password"})
	if err != nil {
		t.Fatal("encode credentials")
	}
	requireStatus(t, request(handler, http.MethodPost, "/auth/register", "", bytes.NewReader(body)), http.StatusCreated)
	resp := request(handler, http.MethodPost, "/auth/login", "", bytes.NewReader(body))
	requireStatus(t, resp, http.StatusOK)
	var result struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &result); err != nil || result.Token == "" {
		t.Fatal("login did not return a token")
	}
	return result.Token
}

func requireFiles(t *testing.T, handler http.Handler, token string, want []fileInfo) {
	t.Helper()
	resp := request(handler, http.MethodGet, "/files", token, nil)
	requireStatus(t, resp, http.StatusOK)
	var got []fileInfo
	if err := json.Unmarshal(resp.Body.Bytes(), &got); err != nil {
		t.Fatal("file list is not a JSON array")
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("file list = %#v, want %#v", got, want)
	}
}

func requireDownload(t *testing.T, handler http.Handler, token string, want []byte) {
	t.Helper()
	resp := request(handler, http.MethodGet, fileURL, token, nil)
	requireStatus(t, resp, http.StatusOK)
	if !bytes.Equal(resp.Body.Bytes(), want) {
		t.Fatalf("download bytes differ, got %d bytes, want %d", resp.Body.Len(), len(want))
	}
}

func TestFileLifecycle(t *testing.T) {
	handler := newFileServer(t)
	token := userToken(t, handler, "alice")
	requireFiles(t, handler, token, []fileInfo{})
	data := bytes.Repeat([]byte{0, 0xff, 0x80, '\r', '\n', 0x1a, 0x5c}, 12000)
	requireStatus(t, request(handler, http.MethodPost, fileURL, token, bytes.NewReader(data)), http.StatusCreated)
	requireFiles(t, handler, token, []fileInfo{{Path: "/report.enc", Size: int64(len(data))}})
	requireStatus(t, request(handler, http.MethodPost, fileURL, token, strings.NewReader("overwrite")), http.StatusConflict)
	requireDownload(t, handler, token, data)
	requireStatus(t, request(handler, http.MethodDelete, fileURL, token, nil), http.StatusNoContent)
	requireStatus(t, request(handler, http.MethodGet, fileURL, token, nil), http.StatusNotFound)
	requireStatus(t, request(handler, http.MethodDelete, fileURL, token, nil), http.StatusNotFound)
	requireFiles(t, handler, token, []fileInfo{})
}

func TestFilesAreIsolatedByUser(t *testing.T) {
	handler := newFileServer(t)
	alice := userToken(t, handler, "alice")
	bob := userToken(t, handler, "bob")
	aliceData, bobData := []byte{0, 1, 0xff}, []byte{0x80, 0xfe, 2, 0}
	requireStatus(t, request(handler, http.MethodPost, fileURL, alice, bytes.NewReader(aliceData)), http.StatusCreated)
	requireFiles(t, handler, bob, []fileInfo{})
	requireStatus(t, request(handler, http.MethodGet, fileURL, bob, nil), http.StatusNotFound)
	requireStatus(t, request(handler, http.MethodDelete, fileURL, bob, nil), http.StatusNotFound)
	requireStatus(t, request(handler, http.MethodPost, fileURL, bob, bytes.NewReader(bobData)), http.StatusCreated)
	requireFiles(t, handler, alice, []fileInfo{{Path: "/report.enc", Size: int64(len(aliceData))}})
	requireFiles(t, handler, bob, []fileInfo{{Path: "/report.enc", Size: int64(len(bobData))}})
	requireDownload(t, handler, alice, aliceData)
	requireDownload(t, handler, bob, bobData)
	requireStatus(t, request(handler, http.MethodDelete, fileURL, alice, nil), http.StatusNoContent)
	requireFiles(t, handler, alice, []fileInfo{})
	requireDownload(t, handler, bob, bobData)
}

func TestFilesRequireAuthorization(t *testing.T) {
	handler := newFileServer(t)
	for _, route := range []struct{ method, path string }{
		{http.MethodGet, "/files"},
		{http.MethodPost, fileURL},
		{http.MethodGet, fileURL},
		{http.MethodDelete, fileURL},
	} {
		t.Run(route.method+route.path, func(t *testing.T) {
			for _, token := range []string{"", "invalid-token", strings.Repeat("A", 43)} {
				requireStatus(t, request(handler, route.method, route.path, token, nil), http.StatusUnauthorized)
			}
		})
	}
}

func TestFileNameCannotContainPath(t *testing.T) {
	handler := newFileServer(t)
	token := userToken(t, handler, "alice")
	for _, path := range []string{"/files/child%2Freport.enc", "/files/child%5Creport.enc", "/files/%2E%2E", "/files/" + strings.Repeat("x", 256)} {
		t.Run(path, func(t *testing.T) {
			requireStatus(t, request(handler, http.MethodPost, path, token, strings.NewReader("data")), http.StatusBadRequest)
		})
	}
	requireFiles(t, handler, token, []fileInfo{})
}

type pausedUpload struct {
	payload *bytes.Reader
	paused  chan struct{}
	resume  chan struct{}
}

func (u pausedUpload) Read(p []byte) (int, error) {
	if u.payload.Len() > 0 {
		return u.payload.Read(p)
	}
	close(u.paused)
	<-u.resume
	return 0, io.EOF
}

func TestUploadIsHiddenUntilComplete(t *testing.T) {
	handler := newFileServer(t)
	token := userToken(t, handler, "alice")
	data := []byte{0xff, 1, 0, '\n'}
	body := pausedUpload{payload: bytes.NewReader(data), paused: make(chan struct{}), resume: make(chan struct{})}
	resume := sync.OnceFunc(func() { close(body.resume) })
	finished := make(chan struct{})
	var response *httptest.ResponseRecorder
	go func() {
		response = request(handler, http.MethodPost, fileURL, token, body)
		close(finished)
	}()
	t.Cleanup(func() {
		resume()
		<-finished
	})
	select {
	case <-body.paused:
	case <-finished:
		t.Fatalf("upload ended before reading the entire body, HTTP status = %d", response.Code)
	case <-time.After(5 * time.Second):
		t.Fatal("upload did not reach the pause point")
	}
	requireFiles(t, handler, token, []fileInfo{})
	requireStatus(t, request(handler, http.MethodGet, fileURL, token, nil), http.StatusNotFound)
	resume()
	<-finished
	requireStatus(t, response, http.StatusCreated)
	requireDownload(t, handler, token, data)
}

func TestFailedUploadDoesNotPublishFile(t *testing.T) {
	handler := newFileServer(t)
	token := userToken(t, handler, "alice")
	body := io.MultiReader(strings.NewReader("partial"), iotest.ErrReader(errors.New("injected read failure")))
	resp := request(handler, http.MethodPost, fileURL, token, body)
	if resp.Code < 400 {
		t.Fatalf("failed upload returned HTTP status %d", resp.Code)
	}
	requireStatus(t, request(handler, http.MethodGet, fileURL, token, nil), http.StatusNotFound)
	requireFiles(t, handler, token, []fileInfo{})
	requireStatus(t, request(handler, http.MethodPost, fileURL, token, strings.NewReader("retry")), http.StatusCreated)
	requireDownload(t, handler, token, []byte("retry"))
}

func TestUploadCanOutlastInitialReadDeadline(t *testing.T) {
	handler := newFileServer(t)
	token := userToken(t, handler, "alice")
	server := httptest.NewUnstartedServer(handler)
	server.Config.ReadTimeout = 100 * time.Millisecond
	server.Start()
	defer server.Close()
	reader, writer := io.Pipe()
	defer reader.Close()
	go func() {
		defer writer.Close()
		if _, err := io.WriteString(writer, "first "); err == nil {
			time.Sleep(250 * time.Millisecond)
			io.WriteString(writer, "last")
		}
	}()
	req, err := http.NewRequest(http.MethodPost, server.URL+fileURL, reader)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("slow upload returned HTTP %d", resp.StatusCode)
	}
	requireDownload(t, handler, token, []byte("first last"))
}
