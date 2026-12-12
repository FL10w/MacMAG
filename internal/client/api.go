package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var ErrUnauthorized = errors.New("сессия недействительна. Войдите снова")

type API struct {
	baseURL string
	client  *http.Client
}

type FileInfo struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}

func NewAPI(baseURL string, httpClient *http.Client) (*API, error) {
	parsed, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.Hostname() == "" || parsed.User != nil || parsed.ForceQuery || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("укажите HTTP-адрес сервера, например http://127.0.0.1:8080")
	}
	config := http.Client{Timeout: 2 * time.Minute}
	if httpClient != nil {
		config = *httpClient
	}
	config.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &API{baseURL: strings.TrimRight(parsed.String(), "/"), client: &config}, nil
}

func (a *API) Register(ctx context.Context, login, password string) error {
	response, err := a.sendCredentials(ctx, "/auth/register", login, password, http.StatusCreated)
	if err != nil {
		return err
	}
	response.Body.Close()
	return nil
}

func (a *API) Login(ctx context.Context, login, password string) (string, error) {
	response, err := a.sendCredentials(ctx, "/auth/login", login, password, http.StatusOK)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	var result struct {
		Token string `json:"token"`
	}
	if !decodeResponse(response.Body, &result) ||
		len(result.Token) != base64.RawURLEncoding.EncodedLen(32) {
		return "", errors.New("сервер вернул некорректный токен")
	}
	if _, err := base64.RawURLEncoding.Strict().DecodeString(result.Token); err != nil {
		return "", errors.New("сервер вернул некорректный токен")
	}
	return result.Token, nil
}

func (a *API) ListFiles(ctx context.Context, token string) ([]FileInfo, error) {
	if token == "" {
		return nil, ErrUnauthorized
	}
	req, err := a.newRequest(ctx, http.MethodGet, "/files", token, nil)
	if err != nil {
		return nil, err
	}
	response, err := a.send(req, http.StatusOK)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	var entries []struct {
		Path string `json:"path"`
		Size *int64 `json:"size"`
	}
	invalidList := errors.New("сервер вернул некорректный список файлов")
	if !decodeResponse(response.Body, &entries) || entries == nil {
		return nil, invalidList
	}
	files := make([]FileInfo, 0, len(entries))
	for _, entry := range entries {
		name, ok := strings.CutPrefix(entry.Path, "/")
		if !ok || !validFileName(name) || entry.Size == nil || *entry.Size < 0 {
			return nil, invalidList
		}
		files = append(files, FileInfo{Path: entry.Path, Size: *entry.Size})
	}
	return files, nil
}

func decodeResponse(body io.Reader, value any) bool {
	decoder := json.NewDecoder(body)
	return decoder.Decode(value) == nil && decoder.Decode(new(any)) == io.EOF
}

func (a *API) UploadFile(ctx context.Context, token, name string, src io.Reader, size int64) error {
	if token == "" {
		return ErrUnauthorized
	}
	if size < -1 || (size != 0 && src == nil) {
		return errors.New("не удалось прочитать файл для отправки")
	}
	path, err := fileRoute(name)
	if err != nil {
		return err
	}
	var body io.Reader = io.NopCloser(src)
	if size == 0 {
		body = http.NoBody
	}
	req, err := a.newRequest(ctx, http.MethodPost, path, token, body)
	if err != nil {
		return err
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", "application/octet-stream")
	response, err := a.send(req, http.StatusCreated)
	if err != nil {
		return err
	}
	response.Body.Close()
	return nil
}

func (a *API) DownloadFile(ctx context.Context, token, name string, dst io.Writer) error {
	if token == "" {
		return ErrUnauthorized
	}
	path, err := fileRoute(name)
	if err != nil {
		return err
	}
	req, err := a.newRequest(ctx, http.MethodGet, path, token, nil)
	if err != nil {
		return err
	}
	response, err := a.send(req, http.StatusOK)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if _, err := io.Copy(dst, response.Body); err != nil {
		return fmt.Errorf("не удалось скачать файл: %w", err)
	}
	return nil
}

func (a *API) DeleteFile(ctx context.Context, token, name string) error {
	if token == "" {
		return ErrUnauthorized
	}
	path, err := fileRoute(name)
	if err != nil {
		return err
	}
	req, err := a.newRequest(ctx, http.MethodDelete, path, token, nil)
	if err != nil {
		return err
	}
	response, err := a.send(req, http.StatusNoContent)
	if err != nil {
		return err
	}
	response.Body.Close()
	return nil
}

func fileRoute(name string) (string, error) {
	if !validFileName(name) {
		return "", errors.New("укажите одно имя файла без пути")
	}
	return "/files/" + url.PathEscape(name), nil
}

func validFileName(name string) bool {
	return name != "" && name != "." && name != ".." && utf8.ValidString(name) &&
		!strings.ContainsAny(name, "/\\") && strings.IndexFunc(name, unicode.IsControl) < 0
}

func (a *API) sendCredentials(ctx context.Context, path, login, password string, status int) (*http.Response, error) {
	body, err := json.Marshal(struct {
		Login    string `json:"login"`
		Password string `json:"password"`
	}{Login: login, Password: password})
	if err != nil {
		return nil, errors.New("не удалось подготовить данные авторизации")
	}
	req, err := a.newRequest(ctx, http.MethodPost, path, "", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return a.send(req, status)
}

func (a *API) newRequest(ctx context.Context, method, path, token string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, a.baseURL+path, body)
	if err != nil {
		return nil, errors.New("не удалось подготовить запрос к серверу")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req, nil
}

func (a *API) send(req *http.Request, status int) (*http.Response, error) {
	resp, err := a.client.Do(req)
	if err != nil {
		var networkError net.Error
		switch {
		case errors.Is(err, context.Canceled):
			return nil, fmt.Errorf("запрос отменён: %w", context.Canceled)
		case errors.As(err, &networkError) && networkError.Timeout():
			return nil, errors.New("сервер не ответил вовремя")
		default:
			return nil, errors.New("не удалось связаться с сервером. Проверьте адрес и запущен ли сервер")
		}
	}
	if resp.StatusCode == status {
		return resp, nil
	}
	defer resp.Body.Close()
	return nil, responseError(resp.StatusCode, req.Header.Get("Authorization") != "")
}

func responseError(status int, authorizedRequest bool) error {
	switch status {
	case http.StatusBadRequest:
		if authorizedRequest {
			return errors.New("сервер отклонил имя файла или данные запроса")
		}
		return errors.New("проверьте логин и пароль. Длина пароля не должна превышать 72 байта")
	case http.StatusUnauthorized:
		if authorizedRequest {
			return ErrUnauthorized
		}
		return errors.New("неверный логин или пароль")
	case http.StatusNotFound:
		if authorizedRequest {
			return errors.New("файл не найден")
		}
		return errors.New("маршрут не найден. Проверьте адрес сервера")
	case http.StatusRequestTimeout:
		return errors.New("сервер прервал запрос из-за слишком долгого ожидания данных")
	case http.StatusConflict:
		if authorizedRequest {
			return errors.New("на сервере уже есть файл с таким именем")
		}
		return errors.New("этот логин уже занят")
	default:
		return fmt.Errorf("сервер вернул HTTP %d", status)
	}
}
