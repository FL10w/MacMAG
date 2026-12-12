package client_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/FL10w/MacMAG/internal/client"
)

func TestConsoleFinishesRequestAtEOF(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/auth/register" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		select {
		case <-r.Context().Done():
		case <-time.After(50 * time.Millisecond):
			w.WriteHeader(http.StatusCreated)
		}
	}))
	defer server.Close()
	api, err := client.NewAPI(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var out bytes.Buffer
	if err := client.RunWithKeyDir(ctx, api, t.TempDir(), strings.NewReader("\uFEFF1\r\nпользователь\r\nпароль"), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Регистрация завершена.") {
		t.Fatalf("client lost the result at EOF: %q", out.String())
	}
}

func TestConsoleEOFWhileCanceledRequestIsFinishing(t *testing.T) {
	listStarted := make(chan struct{})
	listCanceled := make(chan struct{})
	token := strings.Repeat("A", 43)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/login":
			io.WriteString(w, `{"token":"`+token+`"}`)
		case "/files":
			close(listStarted)
			<-r.Context().Done()
			close(listCanceled)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	api, err := client.NewAPI(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	console := runConsole(t, api, t.TempDir())
	console.login(t)
	console.send(t, "3\n")
	select {
	case <-listStarted:
	case <-console.ctx.Done():
		t.Fatal("client did not request the list")
	}
	console.logout(t)
	console.input.Close()
	select {
	case <-listCanceled:
	case <-console.ctx.Done():
		t.Fatal("logout did not cancel the request")
	}
	select {
	case <-console.done:
		if console.err != nil {
			t.Fatal(console.err)
		}
	case <-console.ctx.Done():
		t.Fatal("client did not exit after canceling the request")
	}
}

func TestConsoleRejectsUnusableLinesAndContinues(t *testing.T) {
	var out bytes.Buffer
	input := "\xff\n" + strings.Repeat("x", 256*1024) + "\n3\n0"
	if err := client.RunWithKeyDir(context.Background(), nil, t.TempDir(), strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Некорректная кодировка ввода", "Слишком длинная строка", "Сначала войдите"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("console did not print %q: %q", want, out.String())
		}
	}
}

func TestConsoleReportsReadFailure(t *testing.T) {
	failure := errors.New("input device disconnected")
	input := io.MultiReader(strings.NewReader("1"), iotest.ErrReader(failure))
	var out bytes.Buffer
	err := client.RunWithKeyDir(context.Background(), nil, t.TempDir(), input, &out)
	if !errors.Is(err, failure) || strings.Contains(out.String(), "Логин:") {
		t.Fatalf("client accepted an incomplete line: err = %v, output = %q", err, out.String())
	}
}

type failingOutput struct {
	err error
}

func (w failingOutput) Write([]byte) (int, error) {
	return 0, w.err
}

func TestConsoleReportsWriteFailure(t *testing.T) {
	failure := errors.New("output device disconnected")
	err := client.RunWithKeyDir(context.Background(), nil, t.TempDir(), strings.NewReader("0"), failingOutput{failure})
	if !errors.Is(err, failure) {
		t.Fatalf("client ignored console output failure: %v", err)
	}
}

func TestAPIRejectsInvalidResponses(t *testing.T) {
	token := strings.Repeat("A", 43)
	tests := []struct {
		name string
		path string
		body string
	}{
		{"TokenWithNewline", "/auth/login", `{"token":"` + token + `\n"}`},
		{"TrailingLoginJSON", "/auth/login", `{"token":"` + token + `"} {}`},
		{"TrailingListJSON", "/files", `[] []`},
		{"NullEntry", "/files", `[null]`},
		{"MissingSize", "/files", `[{"path":"/report.enc"}]`},
		{"NegativeSize", "/files", `[{"path":"/report.enc","size":-1}]`},
		{"MultiplePathComponents", "/files", `[{"path":"/a/report.enc","size":0}]`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != tc.path {
					t.Errorf("unexpected path: %s", r.URL.Path)
				}
				io.WriteString(w, tc.body)
			}))
			defer server.Close()
			api, err := client.NewAPI(server.URL, server.Client())
			if err != nil {
				t.Fatal(err)
			}
			if tc.path == "/auth/login" {
				_, err = api.Login(context.Background(), "alice", "password")
			} else {
				_, err = api.ListFiles(context.Background(), token)
			}
			if err == nil {
				t.Fatal("client accepted an invalid response")
			}
		})
	}
}
