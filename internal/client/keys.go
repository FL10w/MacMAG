package client

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

type keyStore struct {
	dir string
}

func (s keyStore) path(digest [32]byte) string {
	return filepath.Join(s.dir, hex.EncodeToString(digest[:])+".key")
}

func (s keyStore) save(digest [32]byte, key []byte) error {
	if err := os.MkdirAll(s.dir, 0700); err != nil {
		return fmt.Errorf("создать хранилище ключей: %w", err)
	}
	temp, err := os.CreateTemp(s.dir, ".key-*")
	if err != nil {
		return fmt.Errorf("создать временную запись ключа: %w", err)
	}
	defer os.Remove(temp.Name())
	_, writeErr := temp.Write(key)
	if writeErr == nil {
		writeErr = temp.Sync()
	}
	if err := errors.Join(writeErr, temp.Close()); err != nil {
		return fmt.Errorf("записать ключ: %w", err)
	}

	if err := os.Link(temp.Name(), s.path(digest)); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("сохранить ключ: %w", err)
		}
		existing, err := s.load(digest)
		if err != nil {
			return err
		}
		defer clear(existing)
		if !bytes.Equal(existing, key) {
			return errors.New("для этого зашифрованного файла уже сохранён другой ключ")
		}
	}
	return nil
}

func (s keyStore) load(digest [32]byte) ([]byte, error) {
	key, err := os.ReadFile(s.path(digest))
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("ключ для этого файла не найден")
	}
	if err != nil {
		return nil, fmt.Errorf("прочитать сохранённый ключ: %w", err)
	}
	switch len(key) {
	case 16, 24, 32:
		return key, nil
	default:
		clear(key)
		return nil, errors.New("сохранённый ключ повреждён")
	}
}
