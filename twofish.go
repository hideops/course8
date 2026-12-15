package main

import (
	"encoding/binary"
	"errors"
	"math/bits"
)

var qt = [2][4][16]byte{
	{{8, 1, 7, 13, 6, 15, 3, 2, 0, 11, 5, 9, 14, 12, 10, 4}, {14, 12, 11, 8, 1, 2, 3, 5, 15, 4, 10, 6, 7, 0, 9, 13}, {11, 10, 5, 14, 6, 13, 9, 0, 12, 8, 15, 3, 2, 4, 7, 1}, {13, 7, 15, 4, 1, 2, 6, 14, 9, 11, 3, 0, 8, 5, 12, 10}},
	{{2, 8, 11, 13, 15, 7, 6, 14, 3, 1, 9, 4, 0, 10, 12, 5}, {1, 14, 2, 11, 4, 12, 3, 7, 6, 13, 10, 5, 15, 9, 0, 8}, {4, 12, 7, 5, 1, 6, 9, 10, 0, 14, 13, 8, 2, 11, 3, 15}, {11, 9, 5, 1, 12, 3, 13, 14, 6, 4, 7, 15, 2, 0, 8, 10}}}

func q(n int, x byte) byte {
	a, b := x>>4, x&15
	a, b = a^b, a^((b>>1)|(b&1)<<3)^((a<<3)&8)
	a, b = qt[n][0][a], qt[n][1][b]
	a, b = a^b, a^((b>>1)|(b&1)<<3)^((a<<3)&8)
	return qt[n][3][b]<<4 | qt[n][2][a]
}
func gfMul(a, b byte, p uint16) byte {
	var r uint16
	x := uint16(a)
	for b != 0 {
		if b&1 != 0 {
			r ^= x
		}
		b >>= 1
		x <<= 1
		if x&256 != 0 {
			x ^= p
		}
	}
	return byte(r)
}
func h(x uint32, l []uint32) uint32 {
	var y [4]byte
	for i := range y {
		y[i] = byte(x >> uint(8*i))
	}
	patterns := [5][4]int{{1, 0, 1, 0}, {0, 0, 1, 1}, {0, 1, 0, 1}, {1, 1, 0, 0}, {1, 0, 0, 1}}
	for j := len(l) - 1; j >= 0; j-- {
		for i := range y {
			y[i] = q(patterns[j+1][i], y[i]) ^ byte(l[j]>>uint(8*i))
		}
	}
	for i := range y {
		y[i] = q(patterns[0][i], y[i])
	}
	m := [4][4]byte{{1, 0xef, 0x5b, 0x5b}, {0x5b, 0xef, 0xef, 1}, {0xef, 0x5b, 1, 0xef}, {0xef, 1, 0xef, 0x5b}}
	var z uint32
	for i := 0; i < 4; i++ {
		var b byte
		for j := 0; j < 4; j++ {
			b ^= gfMul(m[i][j], y[j], 0x169)
		}
		z |= uint32(b) << uint(8*i)
	}
	return z
}

type Twofish struct {
	k [40]uint32
	s []uint32
}

func NewTwofish(key []byte) (*Twofish, error) {
	if len(key) != 16 && len(key) != 24 && len(key) != 32 {
		return nil, errors.New("invalid key size")
	}
	n := len(key) / 8
	t := &Twofish{s: make([]uint32, n)}
	e, o := make([]uint32, n), make([]uint32, n)
	rs := [4][8]byte{{1, 0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e}, {0xa4, 0x56, 0x82, 0xf3, 0x1e, 0xc6, 0x68, 0xe5}, {2, 0xa1, 0xfc, 0xc1, 0x47, 0xae, 0x3d, 0x19}, {0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e, 3}}
	for i := 0; i < n; i++ {
		e[i] = binary.LittleEndian.Uint32(key[8*i:])
		o[i] = binary.LittleEndian.Uint32(key[8*i+4:])
		for j := 0; j < 4; j++ {
			var b byte
			for k := 0; k < 8; k++ {
				b ^= gfMul(rs[j][k], key[8*i+k], 0x14d)
			}
			t.s[n-1-i] |= uint32(b) << uint(8*j)
		}
	}
	for i := 0; i < 20; i++ {
		a := h(uint32(2*i)*0x01010101, e)
		b := bits.RotateLeft32(h(uint32(2*i+1)*0x01010101, o), 8)
		t.k[2*i] = a + b
		t.k[2*i+1] = bits.RotateLeft32(a+2*b, 9)
	}
	return t, nil
}
func (t *Twofish) BlockSize() int { return 16 }
func (t *Twofish) Encrypt(dst, src []byte) {
	var x [4]uint32
	for i := range x {
		x[i] = binary.LittleEndian.Uint32(src[4*i:]) ^ t.k[i]
	}
	for i := 0; i < 16; i++ {
		a, b := h(x[0], t.s), h(bits.RotateLeft32(x[1], 8), t.s)
		x[2] = bits.RotateLeft32(x[2]^(a+b+t.k[8+2*i]), -1)
		x[3] = bits.RotateLeft32(x[3], 1) ^ (a + 2*b + t.k[9+2*i])
		x = [4]uint32{x[2], x[3], x[0], x[1]}
	}
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint32(dst[4*i:], x[(i+2)%4]^t.k[4+i])
	}
}
func (t *Twofish) Decrypt(dst, src []byte) {
	var x [4]uint32
	for i := 0; i < 4; i++ {
		x[(i+2)%4] = binary.LittleEndian.Uint32(src[4*i:]) ^ t.k[4+i]
	}
	for i := 15; i >= 0; i-- {
		x = [4]uint32{x[2], x[3], x[0], x[1]}
		a, b := h(x[0], t.s), h(bits.RotateLeft32(x[1], 8), t.s)
		x[2] = bits.RotateLeft32(x[2], 1) ^ (a + b + t.k[8+2*i])
		x[3] = bits.RotateLeft32(x[3]^(a+2*b+t.k[9+2*i]), -1)
	}
	for i := range x {
		binary.LittleEndian.PutUint32(dst[4*i:], x[i]^t.k[i])
	}
}
