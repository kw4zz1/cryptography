package rc5

import (
	"encoding/binary"
	"math/bits"
)

var (
	magicP = map[int]uint64{16: 0xB7E1, 32: 0xB7E15163, 64: 0xB7E151628AED2A6B}
	magicQ = map[int]uint64{16: 0x9E37, 32: 0x9E3779B9, 64: 0x9E3779B97F4A7C15}
)

type RC5 struct {
	w       int
	r       int
	mask    uint64
	subkeys []uint64
}

func New(w, r int) *RC5 {
	mask := uint64((1 << uint(w)) - 1)
	if w == 64 {
		mask = ^uint64(0)
	}
	return &RC5{w: w, r: r, mask: mask}
}

func (rc *RC5) BlockSize() int { return rc.w / 4 }

func (rc *RC5) SetRoundKeys(key []byte) {
	rc.subkeys = rc.expandKey(key)
}

func (rc *RC5) Encrypt(block []byte) []byte {
	A, B := rc.load(block)
	A = (A + rc.subkeys[0]) & rc.mask
	B = (B + rc.subkeys[1]) & rc.mask
	for i := 1; i <= rc.r; i++ {
		A = (rc.rotl(A^B, B) + rc.subkeys[2*i]) & rc.mask
		B = (rc.rotl(B^A, A) + rc.subkeys[2*i+1]) & rc.mask
	}
	return rc.store(A, B)
}

func (rc *RC5) Decrypt(block []byte) []byte {
	A, B := rc.load(block)
	for i := rc.r; i >= 1; i-- {
		B = rc.rotr((B-rc.subkeys[2*i+1])&rc.mask, A) ^ A
		A = rc.rotr((A-rc.subkeys[2*i])&rc.mask, B) ^ B
	}
	B = (B - rc.subkeys[1]) & rc.mask
	A = (A - rc.subkeys[0]) & rc.mask
	return rc.store(A, B)
}

func (rc *RC5) rotl(x, amount uint64) uint64 {
	switch rc.w {
	case 16:
		return uint64(bits.RotateLeft16(uint16(x), int(amount&15)))
	case 32:
		return uint64(bits.RotateLeft32(uint32(x), int(amount&31)))
	default:
		return bits.RotateLeft64(x, int(amount&63))
	}
}

func (rc *RC5) rotr(x, amount uint64) uint64 {
	switch rc.w {
	case 16:
		return uint64(bits.RotateLeft16(uint16(x), -int(amount&15)))
	case 32:
		return uint64(bits.RotateLeft32(uint32(x), -int(amount&31)))
	default:
		return bits.RotateLeft64(x, -int(amount&63))
	}
}

func (rc *RC5) load(block []byte) (A, B uint64) {
	switch rc.w {
	case 16:
		A = uint64(binary.LittleEndian.Uint16(block))
		B = uint64(binary.LittleEndian.Uint16(block[2:]))
	case 32:
		A = uint64(binary.LittleEndian.Uint32(block))
		B = uint64(binary.LittleEndian.Uint32(block[4:]))
	default:
		A = binary.LittleEndian.Uint64(block)
		B = binary.LittleEndian.Uint64(block[8:])
	}
	return
}

func (rc *RC5) store(A, B uint64) []byte {
	out := make([]byte, rc.BlockSize())
	switch rc.w {
	case 16:
		binary.LittleEndian.PutUint16(out, uint16(A))
		binary.LittleEndian.PutUint16(out[2:], uint16(B))
	case 32:
		binary.LittleEndian.PutUint32(out, uint32(A))
		binary.LittleEndian.PutUint32(out[4:], uint32(B))
	default:
		binary.LittleEndian.PutUint64(out, A)
		binary.LittleEndian.PutUint64(out[8:], B)
	}
	return out
}

func (rc *RC5) expandKey(key []byte) []uint64 {
	u := rc.w / 8
	b := len(key)
	if b == 0 {
		b = 1
		key = []byte{0}
	}
	c := (b + u - 1) / u
	t := 2 * (rc.r + 1)

	L := make([]uint64, c)
	for i := b - 1; i >= 0; i-- {
		L[i/u] = (rc.rotl(L[i/u], 8) + uint64(key[i])) & rc.mask
	}

	S := make([]uint64, t)
	S[0] = magicP[rc.w]
	for i := 1; i < t; i++ {
		S[i] = (S[i-1] + magicQ[rc.w]) & rc.mask
	}

	A, B := uint64(0), uint64(0)
	i, j := 0, 0
	for k := 0; k < max(3*t, 3*c); k++ {
		S[i] = rc.rotl((S[i]+A+B)&rc.mask, 3)
		A = S[i]
		L[j] = rc.rotl((L[j]+A+B)&rc.mask, A+B)
		B = L[j]
		i = (i + 1) % t
		j = (j + 1) % c
	}
	return S
}
