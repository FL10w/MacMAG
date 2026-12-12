package cipher

import (
	stdcipher "crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	AlgorithmMacGuffin = "macguffin"
	AlgorithmMagenta   = "magenta"

	fileMagic        = "MMAG"
	fileVersion      = 1
	fileMacGuffinID  = 1
	fileMagentaID    = 2
	fileVersionIndex = len(fileMagic)
	fileIDIndex      = fileVersionIndex + 1
	filePrefixSize   = fileIDIndex + 1
)

func EncryptFile(srcPath, dstPath, algorithm string, key []byte) error {
	return encryptFile(srcPath, dstPath, algorithm, key, nil)
}

func EncryptFileWithHash(srcPath, dstPath, algorithm string, key []byte) ([sha256.Size]byte, error) {
	digest := sha256.New()
	if err := encryptFile(srcPath, dstPath, algorithm, key, digest); err != nil {
		return [sha256.Size]byte{}, err
	}
	return [sha256.Size]byte(digest.Sum(nil)), nil
}

func encryptFile(srcPath, dstPath, algorithm string, key []byte, digest io.Writer) error {
	var id byte
	switch strings.ToLower(algorithm) {
	case AlgorithmMacGuffin:
		id = fileMacGuffinID
	case AlgorithmMagenta:
		id = fileMagentaID
	default:
		return fmt.Errorf("cipher: unknown file algorithm %q", algorithm)
	}
	block, err := newFileBlock(id, key)
	if err != nil {
		return err
	}

	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	header := make([]byte, filePrefixSize+block.BlockSize())
	copy(header, fileMagic)
	header[fileVersionIndex] = fileVersion
	header[fileIDIndex] = id
	iv := header[filePrefixSize:]
	if _, err := rand.Read(iv); err != nil {
		return fmt.Errorf("cipher: generate file IV: %w", err)
	}
	stream := stdcipher.NewCTR(block, iv)
	return writeCTRFile(dstPath, src, stream, header, digest)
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
	if version := prefix[fileVersionIndex]; version != fileVersion {
		return fmt.Errorf("cipher: unsupported file version %d", version)
	}
	block, err := newFileBlock(prefix[fileIDIndex], key)
	if err != nil {
		return err
	}
	iv := make([]byte, block.BlockSize())
	if _, err := io.ReadFull(src, iv); err != nil {
		return fmt.Errorf("cipher: read file IV: %w", err)
	}
	stream := stdcipher.NewCTR(block, iv)
	return writeCTRFile(dstPath, src, stream, nil, nil)
}

func newFileBlock(id byte, key []byte) (stdcipher.Block, error) {
	switch id {
	case fileMacGuffinID:
		return NewMacGuffin(key)
	case fileMagentaID:
		return NewMagenta(key)
	default:
		return nil, fmt.Errorf("cipher: unknown file algorithm ID %d", id)
	}
}

func writeCTRFile(dstPath string, src io.Reader, stream stdcipher.Stream, header []byte, digest io.Writer) (err error) {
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

	var out io.Writer = dst
	if digest != nil {
		out = io.MultiWriter(out, digest)
	}
	if len(header) > 0 {
		if _, err := out.Write(header); err != nil {
			return fmt.Errorf("cipher: write file header: %w", err)
		}
	}
	reader := &stdcipher.StreamReader{S: stream, R: src}
	if _, err := io.Copy(out, reader); err != nil {
		return fmt.Errorf("cipher: process file data: %w", err)
	}
	return nil
}
