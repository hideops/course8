package main

import (
	"encoding/binary"
	"errors"
	"math/bits"
)

type Camellia struct {
	kw     [4]uint64
	k      [24]uint64
	kl     [6]uint64
	rounds int
}
type pair [2]uint64

func rotate(p pair, n int) pair {
	if n >= 64 {
		p[0], p[1] = p[1], p[0]
		n -= 64
	}
	if n == 0 {
		return p
	}
	return pair{p[0]<<n | p[1]>>(64-n), p[1]<<n | p[0]>>(64-n)}
}

var sbox = [256]byte{
	112, 130, 44, 236, 179, 39, 192, 229, 228, 133, 87, 53, 234, 12, 174, 65,
	35, 239, 107, 147, 69, 25, 165, 33, 237, 14, 79, 78, 29, 101, 146, 189,
	134, 184, 175, 143, 124, 235, 31, 206, 62, 48, 220, 95, 94, 197, 11, 26,
	166, 225, 57, 202, 213, 71, 93, 61, 217, 1, 90, 214, 81, 86, 108, 77,
	139, 13, 154, 102, 251, 204, 176, 45, 116, 18, 43, 32, 240, 177, 132, 153,
	223, 76, 203, 194, 52, 126, 118, 5, 109, 183, 169, 49, 209, 23, 4, 215,
	20, 88, 58, 97, 222, 27, 17, 28, 50, 15, 156, 22, 83, 24, 242, 34,
	254, 68, 207, 178, 195, 181, 122, 145, 36, 8, 232, 168, 96, 252, 105, 80,
	170, 208, 160, 125, 161, 137, 98, 151, 84, 91, 30, 149, 224, 255, 100, 210,
	16, 196, 0, 72, 163, 247, 117, 219, 138, 3, 230, 218, 9, 63, 221, 148,
	135, 92, 131, 2, 205, 74, 144, 51, 115, 103, 246, 243, 157, 127, 191, 226,
	82, 155, 216, 38, 200, 55, 198, 59, 129, 150, 111, 75, 19, 190, 99, 46,
	233, 121, 167, 140, 159, 110, 188, 142, 41, 245, 249, 182, 47, 253, 180, 89,
	120, 152, 6, 106, 231, 70, 113, 186, 212, 37, 171, 66, 136, 162, 141, 250,
	114, 7, 185, 85, 248, 238, 172, 10, 54, 73, 42, 104, 60, 56, 241, 164,
	64, 40, 211, 123, 187, 201, 67, 193, 21, 227, 173, 244, 119, 199, 128, 158,
}

func camF(x, k uint64) uint64 {
	x ^= k
	var t [8]byte
	for i := 0; i < 8; i++ {
		t[i] = byte(x >> uint(56-8*i))
	}
	a := sbox[t[0]]
	b := bits.RotateLeft8(sbox[t[1]], 1)
	c := bits.RotateLeft8(sbox[t[2]], -1)
	d := sbox[bits.RotateLeft8(t[3], 1)]
	e := bits.RotateLeft8(sbox[t[4]], 1)
	f := bits.RotateLeft8(sbox[t[5]], -1)
	g := sbox[bits.RotateLeft8(t[6], 1)]
	h := sbox[t[7]]
	y := [8]byte{a ^ c ^ d ^ f ^ g ^ h, a ^ b ^ d ^ e ^ g ^ h, a ^ b ^ c ^ e ^ f ^ h, b ^ c ^ d ^ e ^ f ^ g, a ^ b ^ f ^ g ^ h, b ^ c ^ e ^ g ^ h, c ^ d ^ e ^ f ^ h, a ^ d ^ e ^ f ^ g}
	return binary.BigEndian.Uint64(y[:])
}
func fl(x, k uint64) uint64 {
	l, r := uint32(x>>32), uint32(x)
	r ^= bits.RotateLeft32(l&uint32(k>>32), 1)
	l ^= r | uint32(k)
	return uint64(l)<<32 | uint64(r)
}
func flInv(x, k uint64) uint64 {
	l, r := uint32(x>>32), uint32(x)
	l ^= r | uint32(k)
	r ^= bits.RotateLeft32(l&uint32(k>>32), 1)
	return uint64(l)<<32 | uint64(r)
}
func NewCamellia(key []byte) (*Camellia, error) {
	if len(key) != 16 && len(key) != 24 && len(key) != 32 {
		return nil, errors.New("invalid key size")
	}
	L := pair{binary.BigEndian.Uint64(key), binary.BigEndian.Uint64(key[8:])}
	var R pair
	if len(key) >= 24 {
		R[0] = binary.BigEndian.Uint64(key[16:])
		R[1] = ^R[0]
	}
	if len(key) == 32 {
		R[1] = binary.BigEndian.Uint64(key[24:])
	}
	a, b := L[0]^R[0], L[1]^R[1]
	b ^= camF(a, 0xA09E667F3BCC908B)
	a ^= camF(b, 0xB67AE8584CAA73B2)
	a ^= L[0]
	b ^= L[1]
	b ^= camF(a, 0xC6EF372FE94F82BE)
	a ^= camF(b, 0x54FF53A5F1D36F1C)
	A := pair{a, b}
	c := &Camellia{rounds: 18}
	c.kw[0], c.kw[1] = L[0], L[1]
	put := func(i int, p pair, n int) { v := rotate(p, n); c.k[i], c.k[i+1] = v[0], v[1] }
	layer := func(i int, p pair, n int) { v := rotate(p, n); c.kl[i], c.kl[i+1] = v[0], v[1] }
	if len(key) == 16 {
		put(0, A, 0)
		put(2, L, 15)
		put(4, A, 15)
		layer(0, A, 30)
		put(6, L, 45)
		c.k[8] = rotate(A, 45)[0]
		c.k[9] = rotate(L, 60)[1]
		put(10, A, 60)
		layer(2, L, 77)
		put(12, L, 94)
		put(14, A, 94)
		put(16, L, 111)
		v := rotate(A, 111)
		c.kw[2], c.kw[3] = v[0], v[1]
	} else {
		a ^= R[0]
		b ^= R[1]
		b ^= camF(a, 0x10E527FADE682D1D)
		a ^= camF(b, 0xB05688C2B3E6C1FD)
		B := pair{a, b}
		c.rounds = 24
		put(0, B, 0)
		put(2, R, 15)
		put(4, A, 15)
		layer(0, R, 30)
		put(6, B, 30)
		put(8, L, 45)
		put(10, A, 45)
		layer(2, L, 60)
		put(12, R, 60)
		put(14, B, 60)
		put(16, L, 77)
		layer(4, A, 77)
		put(18, R, 94)
		put(20, A, 94)
		put(22, L, 111)
		v := rotate(B, 111)
		c.kw[2], c.kw[3] = v[0], v[1]
	}
	return c, nil
}
func (c *Camellia) BlockSize() int { return 16 }
func (c *Camellia) Encrypt(dst, src []byte) {
	l, r := binary.BigEndian.Uint64(src)^c.kw[0], binary.BigEndian.Uint64(src[8:])^c.kw[1]
	for i := 0; i < c.rounds; i++ {
		l, r = r^camF(l, c.k[i]), l
		if (i+1)%6 == 0 && i+1 < c.rounds {
			j := 2 * (i / 6)
			l = fl(l, c.kl[j])
			r = flInv(r, c.kl[j+1])
		}
	}
	binary.BigEndian.PutUint64(dst, r^c.kw[2])
	binary.BigEndian.PutUint64(dst[8:], l^c.kw[3])
}
func (c *Camellia) Decrypt(dst, src []byte) {
	r, l := binary.BigEndian.Uint64(src)^c.kw[2], binary.BigEndian.Uint64(src[8:])^c.kw[3]
	for i := c.rounds - 1; i >= 0; i-- {
		if (i+1)%6 == 0 && i+1 < c.rounds {
			j := 2 * (i / 6)
			l = flInv(l, c.kl[j])
			r = fl(r, c.kl[j+1])
		}
		l, r = r, l^camF(r, c.k[i])
	}
	binary.BigEndian.PutUint64(dst, l^c.kw[0])
	binary.BigEndian.PutUint64(dst[8:], r^c.kw[1])
}
