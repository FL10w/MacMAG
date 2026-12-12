package client

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/FL10w/MacMAG/internal/cipher"
)

func uploadEncrypted(ctx context.Context, api *API, keys keyStore, token, source, name, algorithm string) error {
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

	size := 32
	if algorithm == cipher.AlgorithmMacGuffin {
		size = 16
	}
	key := make([]byte, size)
	defer clear(key)
	if _, err := rand.Read(key); err != nil {
		return fmt.Errorf("сгенерировать ключ: %w", err)
	}
	return withTemporaryFile(func(path string) error {
		digest, err := cipher.EncryptFileWithHash(source, path, algorithm, key)
		if err != nil {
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
		if err := keys.save(digest, key); err != nil {
			return err
		}
		return api.UploadFile(ctx, token, name, file, info.Size())
	})
}

func downloadEncrypted(ctx context.Context, api *API, keys keyStore, token, name, destination string) error {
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
		digest := sha256.New()
		downloadErr := api.DownloadFile(ctx, token, name, io.MultiWriter(file, digest))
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
		key, err := keys.load([sha256.Size]byte(digest.Sum(nil)))
		if err != nil {
			return err
		}
		defer clear(key)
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
