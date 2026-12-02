package macguffin_test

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

func TestMacGuffinKnownVector(t *testing.T) {
	key := decodeHex(t, "000102030405060708090a0b0c0d0e0f")
	plaintext := decodeHex(t, "0001020304050607")
	ciphertext := decodeHex(t, "ddd524724dab18e8")
	block, err := cipher.NewMacGuffin(key)
	if err != nil {
		t.Fatal(err)
	}
	if got := block.BlockSize(); got != 8 {
		t.Fatalf("BlockSize() = %d, want 8", got)
	}

	for _, tc := range []struct {
		name string
		run  func(dst, src []byte)
		src  []byte
		want []byte
	}{
		{"Encrypt", block.Encrypt, plaintext, ciphertext},
		{"Decrypt", block.Decrypt, ciphertext, plaintext},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := bytes.Clone(tc.src)
			dst := bytes.Repeat([]byte{0xaa}, 12)
			tc.run(dst, src)
			if !bytes.Equal(dst[:8], tc.want) {
				t.Fatalf("got %x, want %x", dst[:8], tc.want)
			}
			if !bytes.Equal(src, tc.src) {
				t.Fatal("source buffer was modified")
			}
			if !bytes.Equal(dst[8:], []byte{0xaa, 0xaa, 0xaa, 0xaa}) {
				t.Fatal("bytes beyond the first block were modified")
			}

			t.Run("InPlace", func(t *testing.T) {
				buf := bytes.Clone(tc.src)
				tc.run(buf, buf)
				if !bytes.Equal(buf, tc.want) {
					t.Fatalf("got %x, want %x", buf, tc.want)
				}
			})
		})
	}
}

func TestMacGuffinRoundTrip(t *testing.T) {
	type testCase struct {
		name      string
		key       []byte
		plaintext []byte
	}
	cases := []testCase{
		{"ZeroKeyZeroBlock", make([]byte, 16), make([]byte, 8)},
		{"FFKeyFFBlock", bytes.Repeat([]byte{0xff}, 16), bytes.Repeat([]byte{0xff}, 8)},
		{"ZeroKeyFFBlock", make([]byte, 16), bytes.Repeat([]byte{0xff}, 8)},
		{"FFKeyZeroBlock", bytes.Repeat([]byte{0xff}, 16), make([]byte, 8)},
	}

	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 10; i++ {
		tc := testCase{
			name:      fmt.Sprintf("Random%d", i+1),
			key:       make([]byte, 16),
			plaintext: make([]byte, 8),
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
			block, err := cipher.NewMacGuffin(tc.key)
			if err != nil {
				t.Fatal(err)
			}
			ciphertext := make([]byte, block.BlockSize())
			decrypted := make([]byte, block.BlockSize())
			block.Encrypt(ciphertext, tc.plaintext)
			block.Decrypt(decrypted, ciphertext)
			if !bytes.Equal(decrypted, tc.plaintext) {
				t.Fatalf("round trip with key %x: got %x, want %x", tc.key, decrypted, tc.plaintext)
			}
		})
	}
}

func TestMacGuffinInvalidKeySize(t *testing.T) {
	for _, size := range []int{0, 1, 15, 17, 32} {
		t.Run(fmt.Sprintf("Length%d", size), func(t *testing.T) {
			var key []byte
			if size != 0 {
				key = make([]byte, size)
			}
			if _, err := cipher.NewMacGuffin(key); err == nil {
				t.Fatalf("NewMacGuffin with key length %d returned no error", size)
			}
		})
	}
}

func TestMacGuffinInvalidBuffers(t *testing.T) {
	block, err := cipher.NewMacGuffin(make([]byte, 16))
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
				{"ShortSource", 8, 16, 0, 7},
				{"ShortDestination", 8, 15, 0, 8},
				{"OverlapRight", 1, 9, 0, 8},
				{"OverlapLeft", 0, 8, 1, 9},
			} {
				t.Run(tc.name, func(t *testing.T) {
					defer func() {
						if recover() == nil {
							t.Fatal("expected panic")
						}
					}()
					buf := make([]byte, 16)
					operation.run(buf[tc.dstStart:tc.dstEnd], buf[tc.srcStart:tc.srcEnd])
				})
			}
		})
	}
}
