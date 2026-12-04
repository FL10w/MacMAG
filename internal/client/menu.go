package client

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/FL10w/MacMAG/internal/cipher"
)

const (
	registerJob = "Регистрация"
	loginJob    = "Вход"
	listJob     = "Получение списка"
	uploadJob   = "Отправка"
	downloadJob = "Скачивание"
)

type jobResult struct {
	kind    string
	token   string
	message string
	files   []FileInfo
	err     error
}

type menu struct {
	ctx          context.Context
	api          *API
	out          io.Writer
	results      chan jobResult
	workers      sync.WaitGroup
	token        string
	loginPending bool
	listPending  bool
	queuedFiles  *jobResult
	prompt       string
	accept       func(string)
	atMenu       bool
	exiting      bool
}

func Run(ctx context.Context, api *API, input io.Reader, output io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	m := menu{ctx: ctx, api: api, out: output, results: make(chan jobResult)}
	defer func() {
		cancel()
		m.workers.Wait()
	}()
	lines := readMenuInput(ctx, input)
	m.showMenu()
	for !m.exiting {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case input, open := <-lines:
			if !open {
				return nil
			}
			if input.err != nil {
				return fmt.Errorf("чтение ввода: %w", input.err)
			}
			m.accept(input.text)
		case result := <-m.results:
			m.complete(result)
		}
	}
	return nil
}

type menuInput struct {
	text string
	err  error
}

func readMenuInput(ctx context.Context, input io.Reader) <-chan menuInput {
	lines := make(chan menuInput)
	go func() {
		defer close(lines)
		reader := bufio.NewReader(input)
		for {
			line, err := reader.ReadString('\n')
			if len(line) > 0 {
				select {
				case lines <- menuInput{text: strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")}:
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				if !errors.Is(err, io.EOF) {
					select {
					case lines <- menuInput{err: err}:
					case <-ctx.Done():
					}
				}
				return
			}
		}
	}()
	return lines
}

func (m *menu) showMenu() {
	if result := m.queuedFiles; result != nil {
		m.queuedFiles = nil
		if result.token == m.token {
			m.chooseDownload(result.token, result.files)
			return
		}
	}
	fmt.Fprintln(m.out, "\n1. Регистрация\n2. Вход\n3. Отправка файла\n4. Получение файла\n0. Выход")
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
	switch choice {
	case "1":
		m.askCredentials(registerJob)
	case "2":
		if m.loginPending {
			m.reject("Вход уже выполняется.")
			return
		}
		m.askCredentials(loginJob)
	case "3", "4":
		if m.token == "" {
			m.reject("Сначала войдите в учётную запись.")
			return
		}
		if choice == "3" {
			m.askUpload(m.token)
		} else {
			m.requestList(m.token)
		}
	case "0":
		m.exiting = true
	default:
		m.reject("Неизвестный пункт меню.")
	}
}

func (m *menu) start(work func(context.Context) jobResult) {
	m.workers.Add(1)
	go func() {
		defer m.workers.Done()
		result := work(m.ctx)
		select {
		case m.results <- result:
		case <-m.ctx.Done():
		}
	}()
	m.showMenu()
}

func (m *menu) complete(result jobResult) {
	if result.kind == loginJob {
		m.loginPending = false
	}
	if result.kind == listJob {
		m.listPending = false
	}
	fmt.Fprintln(m.out)
	switch {
	case result.err != nil:
		if errors.Is(result.err, ErrUnauthorized) && result.token == m.token {
			m.token = ""
			m.queuedFiles = nil
		}
		fmt.Fprintf(m.out, "%s — %v\n", result.kind, result.err)
	case result.kind == loginJob:
		m.token = result.token
		m.queuedFiles = nil
		fmt.Fprintln(m.out, "Вход выполнен.")
	case result.kind == listJob:
		if result.token != m.token {
			fmt.Fprintln(m.out, "Учётная запись изменилась. Запросите список снова.")
		} else if len(result.files) == 0 {
			fmt.Fprintln(m.out, "На сервере пока нет файлов.")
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
	fmt.Fprint(m.out, m.prompt)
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
				m.start(func(ctx context.Context) jobResult {
					token, err := m.api.Login(ctx, login, password)
					return jobResult{kind: loginJob, token: token, err: err}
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
			var algorithm string
			switch strings.TrimSpace(input) {
			case "1":
				algorithm = cipher.AlgorithmMacGuffin
			case "2":
				algorithm = cipher.AlgorithmMagenta
			default:
				m.reject("Выберите алгоритм под номером 1 или 2.")
				return
			}
			m.ask(keyPrompt(algorithm), func(input string) {
				key, err := parseKey(input, algorithm)
				if err != nil {
					m.reject(err.Error())
					return
				}
				if token != m.token {
					m.reject("Вход изменился. Начните отправку снова.")
					return
				}
				name := filepath.Base(path) + ".enc"
				fmt.Fprintf(m.out, "Отправка файла /%s началась.\n", name)
				m.start(func(ctx context.Context) jobResult {
					err := uploadEncrypted(ctx, m.api, token, path, name, algorithm, key)
					return jobResult{kind: uploadJob, token: token, message: "Файл отправлен — /" + name, err: err}
				})
			})
		})
	})
}

func (m *menu) requestList(token string) {
	if m.listPending {
		m.reject("Список файлов уже запрашивается.")
		return
	}
	m.listPending = true
	fmt.Fprintln(m.out, "Запрашиваю список файлов.")
	m.start(func(ctx context.Context) jobResult {
		files, err := m.api.ListFiles(ctx, token)
		return jobResult{kind: listJob, token: token, files: files, err: err}
	})
}

func (m *menu) chooseDownload(token string, files []FileInfo) {
	for i, file := range files {
		fmt.Fprintf(m.out, "%d. %s — %d байт\n", i+1, file.Path, file.Size)
	}
	m.ask("Номер файла (0 — назад): ", func(input string) {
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
		m.askDownload(token, name)
	})
}

func (m *menu) askDownload(token, name string) {
	m.ask(keyPrompt(""), func(input string) {
		key, err := parseKey(input, "")
		if err != nil {
			m.reject(err.Error())
			return
		}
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
				err := downloadEncrypted(ctx, m.api, token, name, path, key)
				return jobResult{kind: downloadJob, token: token, message: "Файл сохранён — " + path, err: err}
			})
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

func keyPrompt(algorithm string) string {
	if algorithm == cipher.AlgorithmMacGuffin {
		return "Ключ MacGuffin в hex, 32 символа (16 байт): "
	}
	if algorithm == cipher.AlgorithmMagenta {
		return "Ключ MAGENTA в hex, 32, 48 или 64 символа (16, 24 или 32 байта): "
	}
	return "Ключ в hex. MacGuffin — 32 символа, MAGENTA — 32, 48 или 64: "
}

func parseKey(input, algorithm string) ([]byte, error) {
	text := strings.TrimSpace(input)
	switch {
	case algorithm == cipher.AlgorithmMacGuffin && len(text) != 32:
		return nil, errors.New("Для MacGuffin нужен ключ из 32 hex-символов.")
	case len(text) != 32 && len(text) != 48 && len(text) != 64:
		return nil, errors.New("Ключ должен состоять из 32, 48 или 64 hex-символов.")
	}
	key, err := hex.DecodeString(text)
	if err != nil {
		return nil, errors.New("Ключ должен содержать только цифры 0–9 и буквы A–F.")
	}
	return key, nil
}

func uploadEncrypted(ctx context.Context, api *API, token, source, name, algorithm string, key []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	info, err := os.Stat(source)
	if err != nil {
		return fmt.Errorf("открыть исходный файл: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("укажите путь к обычному файлу")
	}
	return withTemporaryFile(func(path string) error {
		if err := cipher.EncryptFile(source, path, algorithm, key); err != nil {
			return fmt.Errorf("зашифровать файл: %w", err)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		file, err := os.Open(path)
		if err != nil {
			return fmt.Errorf("открыть зашифрованный файл: %w", err)
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil {
			return fmt.Errorf("определить размер файла: %w", err)
		}
		return api.UploadFile(ctx, token, name, file, info.Size())
	})
}

func downloadEncrypted(ctx context.Context, api *API, token, name, destination string, key []byte) error {
	if _, err := os.Lstat(destination); err == nil {
		return errors.New("выходной файл уже существует, укажите новый путь")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("проверить выходной путь: %w", err)
	}
	return withTemporaryFile(func(path string) error {
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return fmt.Errorf("создать временный файл: %w", err)
		}
		downloadErr := api.DownloadFile(ctx, token, name, file)
		closeErr := file.Close()
		if downloadErr != nil {
			return downloadErr
		}
		if closeErr != nil {
			return fmt.Errorf("закрыть временный файл: %w", closeErr)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := cipher.DecryptFile(path, destination, key); err != nil {
			return fmt.Errorf("расшифровать файл: %w", err)
		}
		return nil
	})
}

func withTemporaryFile(work func(path string) error) (err error) {
	dir, err := os.MkdirTemp("", "macmag-client-")
	if err != nil {
		return fmt.Errorf("создать временный каталог: %w", err)
	}
	defer func() {
		if cleanupErr := os.RemoveAll(dir); cleanupErr != nil {
			err = errors.Join(err, fmt.Errorf("удалить временный каталог: %w", cleanupErr))
		}
	}()
	return work(filepath.Join(dir, "payload.enc"))
}
