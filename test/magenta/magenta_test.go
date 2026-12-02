package magenta_test

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/rand"
	"testing"

	"github.com/FL10w/MacMAG/internal/cipher"
)

func decodeHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func TestMagentaKnownVectors(t *testing.T) {
	for _, vector := range []struct {
		name       string
		key        string
		ciphertext string
	}{
		{"Key128", "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0", "0909105491f0ef3d363eae828a504e2b"},
		{"Key192", "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8", "b553e21c2169caea8f67d2936ea3b086"},
		{"Key256", "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0", "bc1128eaca812a9e6564107758a28857"},
	} {
		t.Run(vector.name, func(t *testing.T) {
			block, err := cipher.NewMagenta(decodeHex(t, vector.key))
			if err != nil {
				t.Fatal(err)
			}
			plaintext := decodeHex(t, "000102030405060708090a0b0c0d0e0f")
			ciphertext := decodeHex(t, vector.ciphertext)
			for _, operation := range []struct {
				name string
				run  func(dst, src []byte)
				src  []byte
				want []byte
			}{
				{"Encrypt", block.Encrypt, plaintext, ciphertext},
				{"Decrypt", block.Decrypt, ciphertext, plaintext},
			} {
				t.Run(operation.name, func(t *testing.T) {
					src := append(bytes.Clone(operation.src), 0x11, 0x22, 0x33, 0x44)
					originalSource := bytes.Clone(src)
					dst := bytes.Repeat([]byte{0xaa}, 20)
					operation.run(dst, src)
					if !bytes.Equal(dst[:16], operation.want) {
						t.Fatalf("got %x, want %x", dst[:16], operation.want)
					}
					if !bytes.Equal(src, originalSource) {
						t.Fatal("source buffer was modified")
					}
					if !bytes.Equal(dst[16:], []byte{0xaa, 0xaa, 0xaa, 0xaa}) {
						t.Fatal("bytes beyond the first block were modified")
					}

					t.Run("InPlace", func(t *testing.T) {
						buf := bytes.Clone(operation.src)
						operation.run(buf, buf)
						if !bytes.Equal(buf, operation.want) {
							t.Fatalf("got %x, want %x", buf, operation.want)
						}
					})
				})
			}
		})
	}
}

func TestMagentaRoundTrip(t *testing.T) {
	for _, keySize := range []int{16, 24, 32} {
		t.Run(fmt.Sprintf("Key%d", keySize*8), func(t *testing.T) {
			type testCase struct {
				name      string
				key       []byte
				plaintext []byte
			}
			cases := []testCase{
				{"ZeroKeyZeroBlock", make([]byte, keySize), make([]byte, 16)},
				{"FFKeyFFBlock", bytes.Repeat([]byte{0xff}, keySize), bytes.Repeat([]byte{0xff}, 16)},
				{"ZeroKeyFFBlock", make([]byte, keySize), bytes.Repeat([]byte{0xff}, 16)},
				{"FFKeyZeroBlock", bytes.Repeat([]byte{0xff}, keySize), make([]byte, 16)},
			}

			rng := rand.New(rand.NewSource(1))
			for i := 0; i < 10; i++ {
				tc := testCase{
					name:      fmt.Sprintf("Random%d", i+1),
					key:       make([]byte, keySize),
					plaintext: make([]byte, 16),
				}
				for j := range tc.key {
					tc.key[j] = byte(rng.Intn(256))
				}
				for j := range tc.plaintext {
					tc.plaintext[j] = byte(rng.Intn(256))
				}
				cases = append(cases, tc)
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					block, err := cipher.NewMagenta(tc.key)
					if err != nil {
						t.Fatal(err)
					}
					if got := block.BlockSize(); got != 16 {
						t.Fatalf("BlockSize() = %d, want 16", got)
					}
					ciphertext := make([]byte, 16)
					decrypted := make([]byte, 16)
					block.Encrypt(ciphertext, tc.plaintext)
					block.Decrypt(decrypted, ciphertext)
					if !bytes.Equal(decrypted, tc.plaintext) {
						t.Fatalf("round trip with key %x: got %x, want %x", tc.key, decrypted, tc.plaintext)
					}
				})
			}
		})
	}
}

func TestMagentaInvalidKeySize(t *testing.T) {
	for _, size := range []int{0, 1, 15, 17, 23, 25, 31, 33} {
		t.Run(fmt.Sprintf("Length%d", size), func(t *testing.T) {
			var key []byte
			if size != 0 {
				key = make([]byte, size)
			}
			if _, err := cipher.NewMagenta(key); err == nil {
				t.Fatalf("NewMagenta with key length %d returned no error", size)
			}
		})
	}
}

func TestMagentaCopiesKey(t *testing.T) {
	for _, size := range []int{16, 24, 32} {
		t.Run(fmt.Sprintf("Key%d", size*8), func(t *testing.T) {
			key := make([]byte, size)
			for i := range key {
				key[i] = byte(i)
			}
			originalKey := bytes.Clone(key)
			block, err := cipher.NewMagenta(key)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(key, originalKey) {
				t.Fatal("constructor modified the key")
			}
			plaintext := bytes.Repeat([]byte{0x42}, 16)
			want := make([]byte, 16)
			block.Encrypt(want, plaintext)
			for i := range key {
				key[i] ^= 0xff
			}
			got := make([]byte, 16)
			block.Encrypt(got, plaintext)
			if !bytes.Equal(got, want) {
				t.Fatalf("changing the original key changed the cipher: got %x, want %x", got, want)
			}
			decrypted := make([]byte, 16)
			block.Decrypt(decrypted, want)
			if !bytes.Equal(decrypted, plaintext) {
				t.Fatalf("changing the original key changed decryption: got %x, want %x", decrypted, plaintext)
			}
		})
	}
}

func TestMagentaInvalidBuffers(t *testing.T) {
	block, err := cipher.NewMagenta(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	for _, operation := range []struct {
		name string
		run  func(dst, src []byte)
	}{
		{"Encrypt", block.Encrypt},
		{"Decrypt", block.Decrypt},
	} {
		t.Run(operation.name, func(t *testing.T) {
			for _, tc := range []struct {
				name     string
				dstStart int
				dstEnd   int
				srcStart int
				srcEnd   int
			}{
				{"ShortSource", 16, 32, 0, 15},
				{"ShortDestination", 16, 31, 0, 16},
				{"EmptySource", 16, 32, 0, 0},
				{"EmptyDestination", 16, 16, 0, 16},
				{"OverlapRight", 1, 17, 0, 16},
				{"OverlapLeft", 0, 16, 1, 17},
			} {
				t.Run(tc.name, func(t *testing.T) {
					defer func() {
						if recover() == nil {
							t.Fatal("expected panic")
						}
					}()
					buf := make([]byte, 32)
					operation.run(buf[tc.dstStart:tc.dstEnd], buf[tc.srcStart:tc.srcEnd])
				})
			}
		})
	}
}
