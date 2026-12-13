package files_test

import (
	"bytes"
	"errors"
	"math/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/FL10w/MacMAG/internal/cipher"
)

var fileAlgorithms = []struct {
	name      string
	code      cipher.Algorithm
	id        byte
	blockSize int
	key       []byte
}{
	{"MacGuffin", cipher.AlgorithmMacGuffin, 1, 8, []byte("0123456789abcdef")},
	{"MAGENTA", cipher.AlgorithmMagenta, 2, 16, []byte("0123456789abcdef01234567")},
}

func TestFileRoundTrip(t *testing.T) {
	for _, algorithm := range fileAlgorithms {
		t.Run(algorithm.name, func(t *testing.T) {
			for _, tc := range []struct {
				name string
				size int
			}{
				{"Empty", 0},
				{"OneBlock", algorithm.blockSize},
				{"SeventeenBytes", 17},
				{"LargeBinary", 128*1024 + 17},
			} {
				t.Run(tc.name, func(t *testing.T) {
					dir := t.TempDir()
					source := filepath.Join(dir, "source.bin")
					encrypted := filepath.Join(dir, "encrypted.bin")
					decrypted := filepath.Join(dir, "decrypted.bin")

					data := make([]byte, tc.size)
					rng := rand.New(rand.NewSource(42))
					if _, err := rng.Read(data); err != nil {
						t.Fatal(err)
					}
					writeFile(t, source, data)

					if _, err := cipher.EncryptFileWithHash(source, encrypted, algorithm.code, algorithm.key); err != nil {
						t.Fatal(err)
					}
					sealed := readFile(t, encrypted)
					prefix := []byte{'M', 'M', 'A', 'G', 1, algorithm.id}
					headerSize := len(prefix) + algorithm.blockSize
					if len(sealed) != headerSize+len(data) {
						t.Fatalf("encrypted file length = %d, want %d", len(sealed), headerSize+len(data))
					}
					if !bytes.HasPrefix(sealed, prefix) {
						t.Fatalf("header prefix = %x, want %x", sealed[:len(prefix)], prefix)
					}

					if err := cipher.DecryptFile(encrypted, decrypted, algorithm.key); err != nil {
						t.Fatal(err)
					}
					if got := readFile(t, decrypted); !bytes.Equal(got, data) {
						t.Fatalf("decrypted contents differ from the original (%d and %d bytes)", len(got), len(data))
					}
					if !bytes.Equal(readFile(t, source), data) {
						t.Fatal("source file was modified")
					}
					if !bytes.Equal(readFile(t, encrypted), sealed) {
						t.Fatal("encrypted file was modified during decryption")
					}
				})
			}
		})
	}
}

func TestEncryptFileFreshIV(t *testing.T) {
	for _, algorithm := range fileAlgorithms {
		t.Run(algorithm.name, func(t *testing.T) {
			dir := t.TempDir()
			source := filepath.Join(dir, "empty")
			writeFile(t, source, nil)
			first := filepath.Join(dir, "first.bin")
			second := filepath.Join(dir, "second.bin")
			for _, dst := range []string{first, second} {
				if _, err := cipher.EncryptFileWithHash(source, dst, algorithm.code, algorithm.key); err != nil {
					t.Fatal(err)
				}
			}
			const prefixSize = 6
			headerSize := prefixSize + algorithm.blockSize
			firstHeader, secondHeader := readFile(t, first), readFile(t, second)
			if len(firstHeader) != headerSize || len(secondHeader) != headerSize {
				t.Fatalf("header lengths = %d and %d, want %d", len(firstHeader), len(secondHeader), headerSize)
			}
			if bytes.Equal(firstHeader[prefixSize:], secondHeader[prefixSize:]) {
				t.Fatal("two encryptions generated the same IV")
			}
		})
	}
}

func TestFileInvalidKeyLength(t *testing.T) {
	for _, algorithm := range fileAlgorithms {
		t.Run(algorithm.name, func(t *testing.T) {
			dir := t.TempDir()
			source := filepath.Join(dir, "source.bin")
			encrypted := filepath.Join(dir, "encrypted.bin")
			decrypted := filepath.Join(dir, "decrypted.bin")
			data := []byte("plaintext")
			writeFile(t, source, data)

			invalidKey := algorithm.key[:len(algorithm.key)-1]
			if _, err := cipher.EncryptFileWithHash(source, encrypted, algorithm.code, invalidKey); err == nil {
				t.Fatal("encryption accepted a key of incorrect length")
			}
			requireMissing(t, encrypted)
			if !bytes.Equal(readFile(t, source), data) {
				t.Fatal("source file was modified")
			}

			if _, err := cipher.EncryptFileWithHash(source, encrypted, algorithm.code, algorithm.key); err != nil {
				t.Fatal(err)
			}
			if err := cipher.DecryptFile(encrypted, decrypted, invalidKey); err == nil {
				t.Fatal("decryption accepted a key of incorrect length")
			}
			requireMissing(t, decrypted)
		})
	}
}

func TestDecryptFileTruncatedHeader(t *testing.T) {
	for _, algorithm := range fileAlgorithms {
		t.Run(algorithm.name, func(t *testing.T) {
			prefix := []byte{'M', 'M', 'A', 'G', 1, algorithm.id}
			for _, tc := range []struct {
				name string
				data []byte
			}{
				{"Prefix", prefix[:len(prefix)-1]},
				{"IV", append(bytes.Clone(prefix), make([]byte, algorithm.blockSize-1)...)},
			} {
				t.Run(tc.name, func(t *testing.T) {
					dir := t.TempDir()
					source := filepath.Join(dir, "truncated.bin")
					dst := filepath.Join(dir, "decrypted.bin")
					writeFile(t, source, tc.data)

					if err := cipher.DecryptFile(source, dst, algorithm.key); err == nil {
						t.Fatal("decryption accepted a truncated header")
					}
					requireMissing(t, dst)
				})
			}
		})
	}
}

func TestEncryptFilePreservesExistingFiles(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source.bin")
	dst := filepath.Join(dir, "existing.bin")
	data := []byte("plaintext")
	existing := []byte("existing contents")
	writeFile(t, source, data)
	writeFile(t, dst, existing)

	for _, path := range []string{source, dst} {
		if _, err := cipher.EncryptFileWithHash(source, path, cipher.AlgorithmMacGuffin, fileAlgorithms[0].key); err == nil {
			t.Fatalf("encryption overwrote %s", path)
		}
	}
	if !bytes.Equal(readFile(t, source), data) || !bytes.Equal(readFile(t, dst), existing) {
		t.Fatal("an existing file was modified")
	}
}

func TestEncryptFileRemovesIncompleteOutput(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	dst := filepath.Join(dir, "encrypted.bin")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}

	if _, err := cipher.EncryptFileWithHash(source, dst, cipher.AlgorithmMacGuffin, fileAlgorithms[0].key); err == nil {
		t.Fatal("encryption accepted a directory as input")
	}
	requireMissing(t, dst)
	if info, err := os.Stat(source); err != nil || !info.IsDir() {
		t.Fatalf("source directory was not preserved: %v", err)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func requireMissing(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no file at %s, stat error: %v", path, err)
	}
}
