package client_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FL10w/MacMAG/internal/client"
	"github.com/FL10w/MacMAG/internal/server"
	"github.com/FL10w/MacMAG/internal/storage"
)

const aliceMenu = "Вы вошли как: alice\n1. Отправка файла\n2. Получение файла\n3. Список файлов\n4. Удаление файла\n0. Выйти из аккаунта\nВыбор: "

func TestConsoleAccountMenu(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "macmag.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	srv := httptest.NewServer(server.NewWithFileRoot(store, filepath.Join(dir, "files")))
	defer srv.Close()
	api, err := client.NewAPI(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	for _, login := range []string{"alice", "bob"} {
		if err := api.Register(context.Background(), login, "console-test-password"); err != nil {
			t.Fatal(err)
		}
	}

	console := runConsole(t, api, filepath.Join(dir, "keys"))
	console.waitFor(t, "0. Закрыть программу")
	console.output.reset()
	console.send(t, "2\nalice\nwrong-password\n")
	console.waitFor(t, "неверный логин или пароль")
	console.waitFor(t, "0. Закрыть программу")
	console.output.reset()
	console.login(t)
	console.waitFor(t, aliceMenu)
	menu := console.output.text()
	if strings.Contains(menu, "1. Регистрация") || strings.Contains(menu, "2. Вход") {
		t.Fatal("guest menu was printed again after submitting login")
	}
	console.logout(t)
	console.send(t, "3\n")
	console.waitFor(t, "Сначала войдите в учётную запись.")
	console.send(t, "2\nbob\nconsole-test-password\n")
	console.waitFor(t, "Вы вошли как: bob")
	console.exit(t)
}

func TestConsoleFileRoundTrip(t *testing.T) {
	cases := []struct {
		name        string
		choice      string
		keyBits     string
		keyBytes    int
		headerSize  int
		algorithmID byte
	}{
		{"MacGuffin", "1", "", 16, 14, 1},
		{"MAGENTA128", "2", "128", 16, 22, 2},
		{"MAGENTA192", "2", "192", 24, 22, 2},
		{"MAGENTA256", "2", "256", 32, 22, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			keyDir := filepath.Join(t.TempDir(), "keys")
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
			console := runConsole(t, api, keyDir)
			console.send(t, "1\nalice\nconsole-test-password\n")
			console.waitFor(t, "Регистрация завершена.")
			console.login(t)

			console.send(t, "1\n"+source+"\n"+tc.choice+"\n")
			if tc.keyBits != "" {
				console.waitFor(t, "Размер ключа MAGENTA")
				if tc.keyBits == "128" {
					console.output.reset()
					console.send(t, "64\n")
					console.waitFor(t, "Введите 128, 192 или 256.")
					console.waitFor(t, "Размер ключа MAGENTA")
				}
				console.send(t, tc.keyBits+"\n")
			}
			select {
			case <-uploadStarted:
			case <-console.ctx.Done():
				t.Fatal("client did not start uploading")
			}
			entries, err := os.ReadDir(keyDir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 || !entries[0].Type().IsRegular() {
				t.Fatal("client did not save exactly one key before upload")
			}
			keyInfo, err := entries[0].Info()
			if err != nil {
				t.Fatal(err)
			}
			if keyInfo.Size() != int64(tc.keyBytes) {
				t.Fatalf("stored key has %d bytes, want %d", keyInfo.Size(), tc.keyBytes)
			}
			if runtime.GOOS == "linux" {
				for _, path := range []string{keyDir, filepath.Join(keyDir, entries[0].Name())} {
					info, err := os.Stat(path)
					if err != nil {
						t.Fatal(err)
					}
					if perm := info.Mode().Perm(); perm&0077 != 0 {
						t.Fatalf("%s has permissions %04o, want access limited to its owner", path, perm)
					}
				}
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
			userDir := filepath.Join(fileRoot, strconv.FormatInt(userID, 10))
			storedPath := filepath.Join(userDir, remoteName)
			stored, err := os.ReadFile(storedPath)
			if err != nil {
				t.Fatal(err)
			}
			if len(stored) != len(original)+tc.headerSize || !bytes.HasPrefix(stored, []byte{'M', 'M', 'A', 'G', 1, tc.algorithmID}) {
				t.Fatal("server did not store a file encrypted with the requested cipher")
			}
			digest := sha256.Sum256(stored)
			if want := hex.EncodeToString(digest[:]) + ".key"; entries[0].Name() != want {
				t.Fatal("stored key is not indexed by the SHA-256 digest of the encrypted file")
			}
			console.exit(t)

			renamed := "renamed + 100%.enc"
			renamedPath := filepath.Join(userDir, renamed)
			if err := os.Rename(storedPath, renamedPath); err != nil {
				t.Fatal(err)
			}
			console = runConsole(t, api, keyDir)
			console.login(t)

			console.send(t, "2\n")
			console.waitFor(t, "Номер файла")
			console.waitFor(t, "/"+renamed)
			console.waitFor(t, strconv.Itoa(len(stored))+" байт")
			console.output.reset()
			console.send(t, "1\n"+destination+"\n")
			saved := "Файл сохранён — " + destination
			console.waitFor(t, saved)
			console.waitFor(t, "Выбор: ")
			before, after, _ := strings.Cut(console.output.text(), saved)
			if strings.Contains(before, "Выбор:") || strings.Contains(before, "Вы вошли как:") {
				t.Fatal("menu was printed before the download finished")
			}
			if !strings.Contains(after, aliceMenu) {
				t.Fatal("full account menu was not printed after the download result")
			}
			restored, err := os.ReadFile(destination)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(restored, original) {
				t.Fatal("restored file differs from the original")
			}
			console.exit(t)

			t.Run("ChangedCiphertext", func(t *testing.T) {
				stored[len(stored)-1] ^= 1
				if err := os.WriteFile(renamedPath, stored, 0600); err != nil {
					t.Fatal(err)
				}
				console := runConsole(t, api, keyDir)
				console.login(t)
				console.send(t, "2\n")
				console.waitFor(t, "Номер файла")
				rejectedPath := filepath.Join(dir, "rejected.bin")
				console.send(t, "1\n"+rejectedPath+"\n")
				console.waitFor(t, "ключ для этого файла не найден")
				if _, err := os.Stat(rejectedPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("changed ciphertext must not produce an output file, stat: %v", err)
				}
				console.exit(t)
			})
		})
	}
}

func TestConsoleListAndDelete(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "macmag.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	srv := httptest.NewServer(server.NewWithFileRoot(store, filepath.Join(dir, "files")))
	defer srv.Close()
	api, err := client.NewAPI(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const password = "console-test-password"
	if err := api.Register(ctx, "alice", password); err != nil {
		t.Fatal(err)
	}
	token, err := api.Login(ctx, "alice", password)
	if err != nil {
		t.Fatal(err)
	}
	const name = "report + 100%.enc"
	const data = "encrypted bytes"
	if err := api.UploadFile(ctx, token, name, strings.NewReader(data), int64(len(data))); err != nil {
		t.Fatal(err)
	}

	console := runConsole(t, api, filepath.Join(dir, "keys"))
	console.login(t)
	console.waitFor(t, aliceMenu)

	console.output.reset()
	console.send(t, "3\n")
	entry := "1. /" + name + " — " + strconv.Itoa(len(data)) + " байт"
	console.waitFor(t, entry)
	console.waitFor(t, aliceMenu)
	_, after, _ := strings.Cut(console.output.text(), entry)
	if !strings.Contains(after, aliceMenu) || strings.Contains(after, "Номер файла") {
		t.Fatal("listing did not return to the menu without asking to select a file")
	}

	console.output.reset()
	console.send(t, "4\n")
	console.waitFor(t, "Номер файла для удаления (0 — назад): ")
	console.send(t, "1\n")
	deleted := "Файл удалён — /" + name
	console.waitFor(t, deleted)
	console.waitFor(t, aliceMenu)
	_, after, _ = strings.Cut(console.output.text(), deleted)
	if !strings.Contains(after, aliceMenu) {
		t.Fatal("deleting did not print the menu after the result")
	}

	console.output.reset()
	console.send(t, "3\n")
	console.waitFor(t, "На сервере пока нет файлов.")
	console.waitFor(t, aliceMenu)
	console.exit(t)
}

type consoleSession struct {
	ctx    context.Context
	input  *io.PipeWriter
	output *consoleOutput
	done   chan struct{}
	err    error
}

func runConsole(t *testing.T, api *client.API, keyDir string) *consoleSession {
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
		session.err = client.RunWithKeyDir(ctx, api, keyDir, reader, session.output)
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

func (s *consoleSession) login(t *testing.T) {
	t.Helper()
	s.send(t, "2\nalice\nconsole-test-password\n")
	s.waitFor(t, "Вход выполнен.")
}

func (s *consoleSession) exit(t *testing.T) {
	t.Helper()
	s.logout(t)
	s.send(t, "0\n")
	select {
	case <-s.done:
		if s.err != nil {
			t.Fatal(s.err)
		}
	case <-s.ctx.Done():
		t.Fatal("client did not exit")
	}
}

func (s *consoleSession) logout(t *testing.T) {
	t.Helper()
	s.output.reset()
	s.send(t, "0\n")
	s.waitFor(t, "Вы вышли из аккаунта.")
	s.waitFor(t, "0. Закрыть программу")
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
	return bytes.Contains(bytes.ToLower(o.data.Bytes()), bytes.ToLower([]byte(text)))
}

func (o *consoleOutput) reset() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.data.Reset()
}

func (o *consoleOutput) text() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.data.String()
}
