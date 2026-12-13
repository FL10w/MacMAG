package cipher

import (
	"bytes"
	stdcipher "crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
)

type Algorithm byte

const (
	AlgorithmMacGuffin Algorithm = 1
	AlgorithmMagenta   Algorithm = 2

	fileMagic      = "MMAG\x01"
	filePrefixSize = len(fileMagic) + 1
)

func EncryptFileWithHash(srcPath, dstPath string, algorithm Algorithm, key []byte) ([sha256.Size]byte, error) {
	block, err := newFileBlock(algorithm, key)
	if err != nil {
		return [sha256.Size]byte{}, err
	}

	src, err := os.Open(srcPath)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	defer src.Close()

	header := make([]byte, filePrefixSize+block.BlockSize())
	copy(header, fileMagic)
	header[len(fileMagic)] = byte(algorithm)
	iv := header[filePrefixSize:]
	if _, err := rand.Read(iv); err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("cipher: generate file IV: %w", err)
	}
	stream := stdcipher.NewCTR(block, iv)
	ciphertext := &stdcipher.StreamReader{S: stream, R: src}
	contents := io.MultiReader(bytes.NewReader(header), ciphertext)
	digest := sha256.New()
	if err := writeFile(dstPath, io.TeeReader(contents, digest)); err != nil {
		return [sha256.Size]byte{}, err
	}
	return [sha256.Size]byte(digest.Sum(nil)), nil
}

func DecryptFile(srcPath, dstPath string, key []byte) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	var prefix [filePrefixSize]byte
	if _, err := io.ReadFull(src, prefix[:]); err != nil {
		return fmt.Errorf("cipher: read file header: %w", err)
	}
	if string(prefix[:len(fileMagic)]) != fileMagic {
		return errors.New("cipher: invalid file signature")
	}
	block, err := newFileBlock(Algorithm(prefix[len(fileMagic)]), key)
	if err != nil {
		return err
	}
	iv := make([]byte, block.BlockSize())
	if _, err := io.ReadFull(src, iv); err != nil {
		return fmt.Errorf("cipher: read file IV: %w", err)
	}
	stream := stdcipher.NewCTR(block, iv)
	return writeFile(dstPath, &stdcipher.StreamReader{S: stream, R: src})
}

func newFileBlock(algorithm Algorithm, key []byte) (stdcipher.Block, error) {
	switch algorithm {
	case AlgorithmMacGuffin:
		return NewMacGuffin(key)
	case AlgorithmMagenta:
		return NewMagenta(key)
	default:
		return nil, fmt.Errorf("cipher: unknown file algorithm ID %d", algorithm)
	}
}

func writeFile(dstPath string, src io.Reader) (err error) {
	dst, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := dst.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			if removeErr := os.Remove(dstPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				err = errors.Join(err, removeErr)
			}
		}
	}()

	if _, err := io.Copy(dst, src); err != nil {
		return fmt.Errorf("cipher: process file data: %w", err)
	}
	return nil
}
