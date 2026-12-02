package cipher

import (
	stdcipher "crypto/cipher"
	"encoding/binary"
	"fmt"
)

const (
	macGuffinBlockSize = 8
	macGuffinKeySize   = 16
	macGuffinRounds    = 32
)

type macGuffin struct {
	roundKeys [macGuffinRounds][3]uint16
}

var _ stdcipher.Block = (*macGuffin)(nil)

func NewMacGuffin(key []byte) (stdcipher.Block, error) {
	if len(key) != macGuffinKeySize {
		return nil, fmt.Errorf("cipher: invalid MacGuffin key size %d (want %d bytes)", len(key), macGuffinKeySize)
	}
	m := new(macGuffin)
	m.expandKey(key)
	return m, nil
}

func (m *macGuffin) BlockSize() int {
	return macGuffinBlockSize
}

func (m *macGuffin) Encrypt(dst, src []byte) {
	macGuffinCheckBuffers(dst, src)

	left := binary.LittleEndian.Uint16(src[0:2])
	a := binary.LittleEndian.Uint16(src[2:4])
	b := binary.LittleEndian.Uint16(src[4:6])
	c := binary.LittleEndian.Uint16(src[6:8])

	for round := 0; round < macGuffinRounds; round++ {
		k := m.roundKeys[round]
		left ^= macGuffinRound(a^k[0], b^k[1], c^k[2])
		left, a, b, c = a, b, c, left
	}

	binary.LittleEndian.PutUint16(dst[0:2], left)
	binary.LittleEndian.PutUint16(dst[2:4], a)
	binary.LittleEndian.PutUint16(dst[4:6], b)
	binary.LittleEndian.PutUint16(dst[6:8], c)
}

func (m *macGuffin) Decrypt(dst, src []byte) {
	macGuffinCheckBuffers(dst, src)

	left := binary.LittleEndian.Uint16(src[0:2])
	a := binary.LittleEndian.Uint16(src[2:4])
	b := binary.LittleEndian.Uint16(src[4:6])
	c := binary.LittleEndian.Uint16(src[6:8])

	for round := macGuffinRounds - 1; round >= 0; round-- {
		k := m.roundKeys[round]

		left, a, b, c = c^macGuffinRound(left^k[0], a^k[1], b^k[2]), left, a, b
	}

	binary.LittleEndian.PutUint16(dst[0:2], left)
	binary.LittleEndian.PutUint16(dst[2:4], a)
	binary.LittleEndian.PutUint16(dst[4:6], b)
	binary.LittleEndian.PutUint16(dst[6:8], c)
}

func (m *macGuffin) expandKey(key []byte) {
	for offset := 0; offset < macGuffinKeySize; offset += macGuffinBlockSize {
		var block [macGuffinBlockSize]byte
		copy(block[:], key[offset:offset+macGuffinBlockSize])
		for round := 0; round < macGuffinRounds; round++ {
			m.Encrypt(block[:], block[:])
			for word := 0; word < 3; word++ {
				m.roundKeys[round][word] ^= binary.LittleEndian.Uint16(block[2*word : 2*word+2])
			}
		}
	}
}

func macGuffinRound(a, b, c uint16) uint16 {
	var result uint16
	for box, bits := range macGuffinSBoxBits {

		index := (a>>bits[0])&1 |
			((a>>bits[1])&1)<<1 |
			((b>>bits[2])&1)<<2 |
			((b>>bits[3])&1)<<3 |
			((c>>bits[4])&1)<<4 |
			((c>>bits[5])&1)<<5

		result |= uint16(macGuffinSBoxes[box][index]) << (2 * box)
	}
	return result
}

func macGuffinCheckBuffers(dst, src []byte) {
	if len(src) < macGuffinBlockSize {
		panic("cipher: MacGuffin input not full block")
	}
	if len(dst) < macGuffinBlockSize {
		panic("cipher: MacGuffin output not full block")
	}

	for i := 1; i < macGuffinBlockSize; i++ {
		if &dst[0] == &src[i] || &src[0] == &dst[i] {
			panic("cipher: MacGuffin invalid buffer overlap")
		}
	}
}

var macGuffinSBoxBits = [8][6]uint8{
	{2, 5, 6, 9, 11, 13},
	{1, 4, 7, 10, 8, 14},
	{3, 6, 8, 13, 0, 15},
	{12, 14, 1, 2, 4, 10},
	{0, 10, 3, 14, 6, 12},
	{7, 8, 12, 15, 1, 5},
	{9, 15, 5, 11, 2, 7},
	{11, 13, 0, 4, 3, 9},
}

var macGuffinSBoxes = [8][64]uint8{
	{
		2, 0, 0, 3, 3, 1, 1, 0,
		0, 2, 3, 0, 3, 3, 2, 1,
		1, 2, 2, 0, 0, 2, 2, 3,
		1, 3, 3, 1, 0, 1, 1, 2,
		0, 3, 1, 2, 2, 2, 2, 0,
		3, 0, 0, 3, 0, 1, 3, 1,
		3, 1, 2, 3, 3, 1, 1, 2,
		1, 2, 2, 0, 1, 0, 0, 3,
	},
	{
		3, 1, 1, 3, 2, 0, 2, 1,
		0, 3, 3, 0, 1, 2, 0, 2,
		3, 2, 1, 0, 0, 1, 3, 2,
		2, 0, 0, 3, 1, 3, 2, 1,
		0, 3, 2, 2, 1, 2, 3, 1,
		2, 1, 0, 3, 3, 0, 1, 0,
		1, 3, 2, 0, 2, 1, 0, 2,
		3, 0, 1, 1, 0, 2, 3, 3,
	},
	{
		2, 3, 0, 1, 3, 0, 2, 3,
		0, 1, 1, 0, 3, 0, 1, 2,
		1, 0, 3, 2, 2, 1, 1, 2,
		3, 2, 0, 3, 0, 3, 2, 1,
		3, 1, 0, 2, 0, 3, 3, 0,
		2, 0, 3, 3, 1, 2, 0, 1,
		3, 0, 1, 3, 0, 2, 2, 1,
		1, 3, 2, 1, 2, 0, 1, 2,
	},
	{
		1, 3, 3, 2, 2, 3, 1, 1,
		0, 0, 0, 3, 3, 0, 2, 1,
		1, 0, 0, 1, 2, 0, 1, 2,
		3, 1, 2, 2, 0, 2, 3, 3,
		2, 1, 0, 3, 3, 0, 0, 0,
		2, 2, 3, 1, 1, 3, 3, 2,
		3, 3, 1, 0, 1, 1, 2, 3,
		1, 2, 0, 1, 2, 0, 0, 2,
	},
	{
		0, 2, 2, 3, 0, 0, 1, 2,
		1, 0, 2, 1, 3, 3, 0, 1,
		2, 1, 1, 0, 1, 3, 3, 2,
		3, 1, 0, 3, 2, 2, 3, 0,
		0, 3, 0, 2, 1, 2, 3, 1,
		2, 1, 3, 2, 1, 0, 2, 3,
		3, 0, 3, 3, 2, 0, 1, 3,
		0, 2, 1, 0, 0, 1, 2, 1,
	},
	{
		2, 2, 1, 3, 2, 0, 3, 0,
		3, 1, 0, 2, 0, 3, 2, 1,
		0, 0, 3, 1, 1, 3, 0, 2,
		2, 0, 1, 3, 1, 1, 3, 2,
		3, 0, 2, 1, 3, 0, 1, 2,
		0, 3, 2, 1, 2, 3, 1, 2,
		1, 3, 0, 2, 0, 1, 2, 1,
		1, 0, 3, 0, 3, 2, 0, 3,
	},
	{
		0, 3, 3, 0, 0, 3, 2, 1,
		3, 0, 0, 3, 2, 1, 3, 2,
		1, 2, 2, 1, 3, 1, 1, 2,
		1, 0, 2, 3, 0, 2, 1, 0,
		1, 0, 0, 3, 3, 3, 3, 2,
		2, 1, 1, 0, 1, 2, 2, 1,
		2, 3, 3, 1, 0, 0, 2, 3,
		0, 2, 1, 0, 3, 1, 0, 2,
	},
	{
		3, 1, 0, 3, 2, 3, 0, 2,
		0, 2, 3, 1, 3, 1, 1, 0,
		2, 2, 3, 1, 1, 0, 2, 3,
		1, 0, 0, 2, 2, 3, 1, 0,
		1, 0, 3, 1, 0, 2, 1, 1,
		3, 0, 2, 2, 2, 2, 0, 3,
		0, 3, 0, 2, 2, 3, 3, 0,
		3, 1, 1, 1, 1, 0, 2, 3,
	},
}
