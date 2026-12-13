package client

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/FL10w/MacMAG/internal/cipher"
)

const (
	registerJob = "Регистрация"
	loginJob    = "Вход"
	listJob     = "Получение списка"
	uploadJob   = "Отправка"
	downloadJob = "Скачивание"
	deleteJob   = "Удаление"
)

type fileAction uint8

const (
	listOnly fileAction = iota
	downloadSelected
	deleteSelected
)

type jobResult struct {
	kind    string
	token   string
	login   string
	message string
	files   []FileInfo
	action  fileAction
	err     error
}

type menu struct {
	ctx           context.Context
	api           *API
	keys          keyStore
	out           io.Writer
	results       chan jobResult
	workers       sync.WaitGroup
	token         string
	login         string
	sessionCtx    context.Context
	cancelSession context.CancelFunc
	loginPending  bool
	listPending   bool
	queuedFiles   *jobResult
	prompt        string
	accept        func(string)
	atMenu        bool
	exiting       bool
	inputClosed   bool
}

func Run(ctx context.Context, api *API, input io.Reader, output io.Writer) error {
	config, err := os.UserConfigDir()
	if err != nil {
		return fmt.Errorf("определить папку хранилища ключей: %w", err)
	}
	return RunWithKeyDir(ctx, api, filepath.Join(config, "MacMAG", "keys"), input, output)
}

func RunWithKeyDir(ctx context.Context, api *API, keyDir string, input io.Reader, output io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	out := &menuOutput{writer: output}
	m := menu{ctx: ctx, api: api, keys: keyStore{dir: keyDir}, out: out, results: make(chan jobResult)}
	defer func() {
		cancel()
		m.workers.Wait()
	}()
	m.showMenu()
	var lines <-chan menuInput
	if out.err == nil {
		lines = readMenuInput(ctx, input)
	}
	drained := make(chan struct{})
	for out.err == nil && !m.exiting {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-drained:
			return nil
		case input, open := <-lines:
			if !open {
				lines = nil
				m.inputClosed = true
				go func() {
					m.workers.Wait()
					close(drained)
				}()
				continue
			}
			if input.err != nil {
				return fmt.Errorf("чтение ввода: %w", input.err)
			}
			if input.message != "" {
				m.reject(input.message)
			} else {
				m.accept(input.text)
			}
		case result := <-m.results:
			m.complete(result)
		}
	}
	if out.err != nil {
		return fmt.Errorf("запись вывода: %w", out.err)
	}
	return nil
}

type menuOutput struct {
	writer io.Writer
	err    error
}

func (o *menuOutput) Write(p []byte) (int, error) {
	if o.err != nil {
		return 0, o.err
	}
	n, err := o.writer.Write(p)
	if err == nil && n < len(p) {
		err = io.ErrShortWrite
	}
	o.err = err
	return n, err
}

type menuInput struct {
	text    string
	message string
	err     error
}

func readMenuInput(ctx context.Context, input io.Reader) <-chan menuInput {
	lines := make(chan menuInput)
	go func() {
		defer close(lines)
		reader := bufio.NewReaderSize(input, 128*1024)
		first := true
		for ctx.Err() == nil {
			line, err := reader.ReadSlice('\n')
			tooLong := errors.Is(err, bufio.ErrBufferFull)
			for errors.Is(err, bufio.ErrBufferFull) && ctx.Err() == nil {
				line, err = reader.ReadSlice('\n')
			}
			var event menuInput
			switch {
			case ctx.Err() != nil:
				return
			case err != nil && !errors.Is(err, io.EOF):
				event.err = err
			case tooLong:
				event.message = "Слишком длинная строка."
			case len(line) == 0:
				return
			case !utf8.Valid(line):
				event.message = "Некорректная кодировка ввода. Используйте UTF-8."
			default:
				event.text = strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r")
				if first {
					event.text = strings.TrimPrefix(event.text, "\uFEFF")
				}
			}
			first = false
			select {
			case lines <- event:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	return lines
}

func (m *menu) showMenu() {
	if m.inputClosed {
		return
	}
	if result := m.queuedFiles; result != nil {
		m.queuedFiles = nil
		if result.token == m.token {
			m.chooseFile(result.token, result.files, result.action)
			return
		}
	}
	if m.token == "" {
		fmt.Fprintln(m.out, "\n1. Регистрация\n2. Вход\n0. Закрыть программу")
	} else {
		fmt.Fprintf(m.out, "\nВы вошли как: %s\n1. Отправка файла\n2. Получение файла\n3. Список файлов\n4. Удаление файла\n0. Выйти из аккаунта\n", m.login)
	}
	m.ask("Выбор: ", m.chooseAction)
	m.atMenu = true
}

func (m *menu) ask(prompt string, accept func(string)) {
	m.prompt = prompt
	m.accept = accept
	m.atMenu = false
	fmt.Fprint(m.out, prompt)
}

func (m *menu) reject(message string) {
	fmt.Fprintln(m.out, message)
	m.showMenu()
}

func (m *menu) chooseAction(input string) {
	choice := strings.TrimSpace(input)
	if choice == "0" {
		if m.token == "" {
			m.exiting = true
			return
		}
		m.clearSession()
		fmt.Fprintln(m.out, "Вы вышли из аккаунта.")
		m.showMenu()
		return
	}
	if m.loginPending {
		fmt.Fprintln(m.out, "Вход уже выполняется.")
		return
	}
	if m.token == "" {
		switch choice {
		case "1":
			m.askCredentials(registerJob)
		case "2":
			m.askCredentials(loginJob)
		case "3", "4":
			m.reject("Сначала войдите в учётную запись.")
		default:
			m.reject("Неизвестный пункт меню.")
		}
		return
	}
	switch choice {
	case "1":
		m.askUpload(m.token)
	case "2":
		m.requestList(m.token, downloadSelected)
	case "3":
		m.requestList(m.token, listOnly)
	case "4":
		m.requestList(m.token, deleteSelected)
	default:
		m.reject("Неизвестный пункт меню.")
	}
}

func (m *menu) clearSession() {
	m.cancelSession()
	m.sessionCtx, m.cancelSession = nil, nil
	m.login, m.token = "", ""
	m.listPending, m.queuedFiles = false, nil
}

func (m *menu) start(work func(context.Context) jobResult) {
	ctx := m.ctx
	if m.sessionCtx != nil {
		ctx = m.sessionCtx
	}
	m.workers.Add(1)
	go func() {
		defer m.workers.Done()
		result := work(ctx)
		select {
		case m.results <- result:
		case <-ctx.Done():
		}
	}()
	if m.loginPending {
		return
	}
	if m.queuedFiles != nil {
		m.showMenu()
		return
	}
	m.prompt, m.accept, m.atMenu = "Выбор: ", m.chooseAction, true
}

func (m *menu) complete(result jobResult) {
	if result.kind != loginJob && result.token != "" && result.token != m.token {
		return
	}
	if result.kind == loginJob {
		m.loginPending = false
	}
	if result.kind == listJob {
		m.listPending = false
	}
	fmt.Fprintln(m.out)
	switch {
	case result.err != nil:
		fmt.Fprintf(m.out, "%s — %v\n", result.kind, result.err)
		sessionExpired := result.token != "" && errors.Is(result.err, ErrUnauthorized)
		if sessionExpired {
			m.clearSession()
		}
		if result.kind == loginJob || sessionExpired {
			m.showMenu()
			return
		}
	case result.kind == loginJob:
		m.token, m.login = result.token, result.login
		m.sessionCtx, m.cancelSession = context.WithCancel(m.ctx)
		fmt.Fprintln(m.out, "Вход выполнен.")
		m.showMenu()
		return
	case result.kind == listJob:
		if len(result.files) == 0 {
			fmt.Fprintln(m.out, "На сервере пока нет файлов.")
		} else if result.action == listOnly {
			m.printFiles(result.files)
		} else {
			m.queuedFiles = &result
			if m.atMenu {
				m.showMenu()
				return
			}
			fmt.Fprintln(m.out, "Список получен. Выбор файла появится после текущего ввода.")
		}
	default:
		fmt.Fprintln(m.out, result.message)
	}
	if m.atMenu {
		m.showMenu()
		return
	}
	if !m.inputClosed {
		fmt.Fprint(m.out, m.prompt)
	}
}

func (m *menu) askCredentials(kind string) {
	m.ask("Логин: ", func(input string) {
		login := strings.TrimSpace(input)
		if login == "" {
			m.reject("Введите логин.")
			return
		}
		m.ask("Пароль: ", func(password string) {
			if strings.TrimSpace(password) == "" {
				m.reject("Введите пароль.")
				return
			}
			if len(password) > 72 {
				m.reject("Пароль должен содержать не более 72 байт.")
				return
			}
			if kind == loginJob {
				m.loginPending = true
				m.ask("", m.chooseAction)
				m.start(func(ctx context.Context) jobResult {
					token, err := m.api.Login(ctx, login, password)
					return jobResult{kind: loginJob, token: token, login: login, err: err}
				})
				return
			}
			m.start(func(ctx context.Context) jobResult {
				return jobResult{kind: registerJob, message: "Регистрация завершена.", err: m.api.Register(ctx, login, password)}
			})
		})
	})
}

func (m *menu) askUpload(token string) {
	m.ask("Путь к локальному файлу: ", func(input string) {
		path := inputPath(input)
		if path == "" {
			m.reject("Укажите путь к файлу.")
			return
		}
		m.ask("Алгоритм (1 — MacGuffin, 2 — MAGENTA): ", func(input string) {
			switch strings.TrimSpace(input) {
			case "1":
				m.startUpload(token, path, cipher.AlgorithmMacGuffin, 16)
			case "2":
				m.askMagentaKeySize(token, path)
			default:
				m.reject("Выберите алгоритм под номером 1 или 2.")
			}
		})
	})
}

func (m *menu) askMagentaKeySize(token, path string) {
	m.ask("Размер ключа MAGENTA (128, 192 или 256 бит, 0 — назад): ", func(input string) {
		bits, err := strconv.Atoi(strings.TrimSpace(input))
		switch {
		case err == nil && bits == 0:
			m.showMenu()
		case err == nil && (bits == 128 || bits == 192 || bits == 256):
			m.startUpload(token, path, cipher.AlgorithmMagenta, bits/8)
		default:
			fmt.Fprintln(m.out, "Введите 128, 192 или 256.")
			m.askMagentaKeySize(token, path)
		}
	})
}

func (m *menu) startUpload(token, path string, algorithm cipher.Algorithm, keyBytes int) {
	if token != m.token {
		m.reject("Вход изменился. Начните отправку снова.")
		return
	}
	name := filepath.Base(path) + ".enc"
	fmt.Fprintf(m.out, "Отправка файла /%s началась.\n", name)
	m.start(func(ctx context.Context) jobResult {
		err := uploadEncrypted(ctx, m.api, m.keys, token, path, name, algorithm, keyBytes)
		return jobResult{kind: uploadJob, token: token, message: "Файл отправлен — /" + name, err: err}
	})
}

func (m *menu) requestList(token string, action fileAction) {
	if m.listPending {
		m.reject("Список файлов уже запрашивается.")
		return
	}
	m.listPending = true
	fmt.Fprintln(m.out, "Запрашиваю список файлов.")
	m.start(func(ctx context.Context) jobResult {
		files, err := m.api.ListFiles(ctx, token)
		return jobResult{kind: listJob, token: token, files: files, action: action, err: err}
	})
}

func (m *menu) printFiles(files []FileInfo) {
	for i, file := range files {
		fmt.Fprintf(m.out, "%d. %s — %d байт\n", i+1, file.Path, file.Size)
	}
}

func (m *menu) chooseFile(token string, files []FileInfo, action fileAction) {
	m.printFiles(files)
	prompt, selected := "Номер файла (0 — назад): ", m.askDownload
	if action == deleteSelected {
		prompt, selected = "Номер файла для удаления (0 — назад): ", m.deleteFile
	}
	m.ask(prompt, func(input string) {
		number, err := strconv.Atoi(strings.TrimSpace(input))
		if err != nil || number < 0 || number > len(files) {
			m.reject("Выберите номер файла из списка.")
			return
		}
		if number == 0 {
			m.showMenu()
			return
		}
		name := strings.TrimPrefix(files[number-1].Path, "/")
		selected(token, name)
	})
}

func (m *menu) deleteFile(token, name string) {
	if token != m.token {
		m.reject("Вход изменился. Откройте список снова.")
		return
	}
	m.start(func(ctx context.Context) jobResult {
		err := m.api.DeleteFile(ctx, token, name)
		return jobResult{kind: deleteJob, token: token, message: "Файл удалён — /" + name, err: err}
	})
}

func (m *menu) askDownload(token, name string) {
	m.ask("Путь к новому файлу с исходным расширением: ", func(input string) {
		path := inputPath(input)
		if path == "" {
			m.reject("Укажите путь для сохранения файла.")
			return
		}
		if token != m.token {
			m.reject("Вход изменился. Откройте список снова.")
			return
		}
		fmt.Fprintf(m.out, "Скачивание файла /%s началось.\n", name)
		m.start(func(ctx context.Context) jobResult {
			err := downloadEncrypted(ctx, m.api, m.keys, token, name, path)
			return jobResult{kind: downloadJob, token: token, message: "Файл сохранён — " + path, err: err}
		})
	})
}

func inputPath(input string) string {
	path := strings.TrimSpace(input)
	if len(path) >= 2 && path[0] == '"' && path[len(path)-1] == '"' {
		return path[1 : len(path)-1]
	}
	return path
}
