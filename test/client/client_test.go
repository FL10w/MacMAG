package client_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FL10w/MacMAG/internal/client"
	"github.com/FL10w/MacMAG/internal/server"
	"github.com/FL10w/MacMAG/internal/storage"
)

func TestConsoleFileRoundTrip(t *testing.T) {
	cases := []struct {
		name        string
		choice      string
		keySize     int
		algorithmID byte
	}{
		{"MacGuffin", "1", 16, 1},
		{"MAGENTA", "2", 24, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			store, err := storage.Open(filepath.Join(dir, "macmag.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()

			fileRoot := filepath.Join(dir, "server-files")
			handler := server.NewWithFileRoot(store, fileRoot)
			uploadStarted, uploadReleased := make(chan struct{}), make(chan struct{})
			markStarted := sync.OnceFunc(func() { close(uploadStarted) })
			releaseUpload := sync.OnceFunc(func() { close(uploadReleased) })
			httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/files/") {
					markStarted()
					select {
					case <-uploadReleased:
					case <-r.Context().Done():
						return
					}
				}
				handler.ServeHTTP(w, r)
			}))
			defer httpServer.Close()
			defer releaseUpload()

			api, err := client.NewAPI(httpServer.URL, httpServer.Client())
			if err != nil {
				t.Fatal(err)
			}
			source := filepath.Join(dir, "report + 100%.bin")
			destination := filepath.Join(dir, "restored.bin")
			original := bytes.Repeat([]byte{0, 0x80, 0xff, '\r', '\n', 0x1a, 0x5c}, 12001)
			if err := os.WriteFile(source, original, 0600); err != nil {
				t.Fatal(err)
			}
			key := hex.EncodeToString(bytes.Repeat([]byte{0xab}, tc.keySize))

			console := runConsole(t, api)
			console.send(t, "1\nalice\nconsole-test-password\n")
			console.waitFor(t, "Регистрация завершена.")
			console.send(t, "2\nalice\nconsole-test-password\n")
			console.waitFor(t, "Вход выполнен.")

			console.send(t, "3\n"+source+"\n"+tc.choice+"\n"+key+"\n")
			select {
			case <-uploadStarted:
			case <-console.ctx.Done():
				t.Fatal("client did not start uploading")
			}
			console.send(t, "?\n")
			console.waitFor(t, "Неизвестный пункт меню.")
			releaseUpload()
			console.waitFor(t, "Файл отправлен")

			userID, _, err := store.UserByLogin(console.ctx, "alice")
			if err != nil {
				t.Fatal(err)
			}
			remoteName := filepath.Base(source) + ".enc"
			stored, err := os.ReadFile(filepath.Join(fileRoot, strconv.FormatInt(userID, 10), remoteName))
			if err != nil {
				t.Fatal(err)
			}
			if len(stored) <= len(original) || !bytes.HasPrefix(stored, []byte{'M', 'M', 'A', 'G', 1, tc.algorithmID}) {
				t.Fatal("server did not store a file encrypted with the requested cipher")
			}

			console.send(t, "4\n")
			console.waitFor(t, "Номер файла")
			console.waitFor(t, "/"+remoteName)
			console.waitFor(t, strconv.Itoa(len(stored))+" байт")
			console.send(t, "1\n"+key+"\n"+destination+"\n")
			console.waitFor(t, "Файл сохранён")
			restored, err := os.ReadFile(destination)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(restored, original) {
				t.Fatal("restored file differs from the original")
			}

			console.send(t, "0\n")
			select {
			case <-console.done:
				if console.err != nil {
					t.Fatal(console.err)
				}
			case <-console.ctx.Done():
				t.Fatal("client did not exit")
			}
		})
	}
}

type consoleSession struct {
	ctx    context.Context
	input  *io.PipeWriter
	output *consoleOutput
	done   chan struct{}
	err    error
}

func runConsole(t *testing.T, api *client.API) *consoleSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	reader, writer := io.Pipe()
	session := &consoleSession{
		ctx:    ctx,
		input:  writer,
		output: &consoleOutput{updated: make(chan struct{}, 1)},
		done:   make(chan struct{}),
	}
	go func() {
		defer reader.Close()
		session.err = client.Run(ctx, api, reader, session.output)
		close(session.done)
	}()
	t.Cleanup(func() {
		cancel()
		writer.Close()
		reader.Close()
		select {
		case <-session.done:
		case <-time.After(5 * time.Second):
			t.Error("client goroutine did not stop")
		}
	})
	return session
}

func (s *consoleSession) send(t *testing.T, lines string) {
	t.Helper()
	written := make(chan error, 1)
	go func() {
		_, err := io.WriteString(s.input, lines)
		written <- err
	}()
	select {
	case err := <-written:
		if err != nil {
			t.Fatal("write console input:", err)
		}
	case <-s.ctx.Done():
		t.Fatal("client did not accept input")
	}
}

func (s *consoleSession) waitFor(t *testing.T, text string) {
	t.Helper()
	for !s.output.contains(text) {
		select {
		case <-s.output.updated:
		case <-s.done:
			if !s.output.contains(text) {
				t.Fatalf("client exited before printing %q", text)
			}
		case <-s.ctx.Done():
			t.Fatalf("client did not print %q", text)
		}
	}
}

type consoleOutput struct {
	mu      sync.Mutex
	data    bytes.Buffer
	updated chan struct{}
}

func (o *consoleOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	n, err := o.data.Write(p)
	o.mu.Unlock()
	select {
	case o.updated <- struct{}{}:
	default:
	}
	return n, err
}

func (o *consoleOutput) contains(text string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return bytes.Contains(o.data.Bytes(), []byte(text))
}
