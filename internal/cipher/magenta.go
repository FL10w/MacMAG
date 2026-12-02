package cipher

import (
	stdcipher "crypto/cipher"
	"fmt"
)

const magentaBlockSize = 16

type magenta struct {
	roundKeys [8][8]byte
	rounds    int
}

var _ stdcipher.Block = (*magenta)(nil)

func NewMagenta(key []byte) (stdcipher.Block, error) {
	if len(key) != 16 && len(key) != 24 && len(key) != 32 {
		return nil, fmt.Errorf("cipher: invalid MAGENTA key size %d (want 16, 24 or 32 bytes)", len(key))
	}
	m := new(magenta)
	m.expandKey(key)
	return m, nil
}

func (m *magenta) BlockSize() int {
	return magentaBlockSize
}

func (m *magenta) Encrypt(dst, src []byte) {
	magentaCheckBuffers(dst, src)

	var left, right [8]byte
	copy(left[:], src[:8])
	copy(right[:], src[8:16])

	for round := 0; round < m.rounds; round++ {
		f := magentaRound(right, m.roundKeys[round])
		for i := range left {
			left[i] ^= f[i]
		}
		left, right = right, left
	}

	copy(dst[:8], left[:])
	copy(dst[8:16], right[:])
}

func (m *magenta) Decrypt(dst, src []byte) {
	magentaCheckBuffers(dst, src)

	var block [magentaBlockSize]byte
	copy(block[:8], src[8:16])
	copy(block[8:], src[:8])
	m.Encrypt(block[:], block[:])
	copy(dst[:8], block[8:])
	copy(dst[8:16], block[:8])
}

func (m *magenta) expandKey(key []byte) {
	var order []int
	switch len(key) {
	case 16:
		order = []int{0, 0, 1, 1, 0, 0}
	case 24:
		order = []int{0, 1, 2, 2, 1, 0}
	case 32:
		order = []int{0, 1, 2, 3, 3, 2, 1, 0}
	}
	m.rounds = len(order)
	for round, part := range order {
		copy(m.roundKeys[round][:], key[8*part:8*(part+1)])
	}
}

func magentaRound(right, key [8]byte) [8]byte {
	var input [16]byte
	copy(input[:8], right[:])
	copy(input[8:], key[:])

	state := magentaT(input)
	for iteration := 1; iteration < 3; iteration++ {
		var mixed [16]byte
		for i := 0; i < 8; i++ {

			mixed[i] = input[i] ^ state[2*i]
			mixed[i+8] = input[i+8] ^ state[2*i+1]
		}
		state = magentaT(mixed)
	}

	var result [8]byte
	for i := range result {
		result[i] = state[2*i]
	}
	return result
}

func magentaT(input [16]byte) [16]byte {
	for i := 0; i < 4; i++ {
		input = magentaPi(input)
	}
	return input
}

func magentaPi(input [16]byte) [16]byte {
	var result [16]byte
	for i := 0; i < 8; i++ {
		x, y := input[i], input[i+8]
		result[2*i] = magentaA(x, y)
		result[2*i+1] = magentaA(y, x)
	}
	return result
}

func magentaA(x, y byte) byte {
	return magentaF[x^magentaF[y]]
}

var magentaF = func() [256]byte {
	var table [256]byte
	value := byte(1)
	for x := 0; x < 255; x++ {
		table[x] = value
		highBit := value & 0x80
		value <<= 1
		if highBit != 0 {

			value ^= 0x65
		}
	}

	return table
}()

func magentaCheckBuffers(dst, src []byte) {
	if len(src) < magentaBlockSize {
		panic("cipher: MAGENTA input not full block")
	}
	if len(dst) < magentaBlockSize {
		panic("cipher: MAGENTA output not full block")
	}

	for i := 1; i < magentaBlockSize; i++ {
		if &dst[0] == &src[i] || &src[0] == &dst[i] {
			panic("cipher: MAGENTA invalid buffer overlap")
		}
	}
}
