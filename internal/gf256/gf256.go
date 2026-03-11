package gf256

import "fmt"

type Field struct {
	mod byte
}

var ErrReducible = fmt.Errorf("gf256: modulus is reducible over GF(2^8)")

func New(mod byte) (*Field, error) {
	if !IsIrreducible(mod) {
		return nil, ErrReducible
	}
	return &Field{mod: mod}, nil
}

func Must(mod byte) *Field {
	f, err := New(mod)
	if err != nil {
		panic(err)
	}
	return f
}

func Add(a, b byte) byte {
	return a ^ b
}

func degree(p uint16) int {
	d := -1
	for p != 0 {
		d++
		p >>= 1
	}
	return d
}

func polyMod(a, b uint16) uint16 {
	db := degree(b)
	for degree(a) >= db {
		a ^= b << uint(degree(a)-db)
	}
	return a
}

func (f *Field) Mul(a, b byte) byte {
	mod16 := uint16(f.mod) | 0x100
	var result uint16
	av := uint16(a)
	bv := uint16(b)
	for bv != 0 {
		if bv&1 != 0 {
			result ^= av
		}
		av <<= 1
		bv >>= 1
	}
	return byte(polyMod(result, mod16))
}

func (f *Field) Inv(a byte) byte {
	if a == 0 {
		panic("gf256: inverse of zero is undefined")
	}
	result := byte(1)
	for i := 0; i < 254; i++ {
		result = f.Mul(result, a)
	}
	return result
}

func IsIrreducible(mod byte) bool {
	p := uint16(mod) | 0x100
	for deg := 1; deg <= 4; deg++ {
		lo := uint16(1) << uint(deg)
		hi := lo << 1
		for d := lo; d < hi; d++ {
			if polyMod(p, d) == 0 {
				return false
			}
		}
	}
	return true
}

func AllIrreducible() []byte {
	var result []byte
	for i := 0; i < 256; i++ {
		if IsIrreducible(byte(i)) {
			result = append(result, byte(i))
		}
	}
	return result
}

func Factorize(poly uint32, n int) []uint32 {
	if n < 1 {
		return nil
	}
	if poly == 0 {
		return []uint32{0}
	}
	var factors []uint32
	for d := uint32(2); d < (uint32(1) << uint(n)); d++ {
		divisor := d | (uint32(1) << uint(n))
		if !IsIrreducible(byte(d)) {
			continue
		}
		for {
			r := polyMod32(uint64(poly)|uint64(1)<<uint(degree32(poly)+n), uint64(divisor))
			if r == 0 {
				factors = append(factors, divisor)
				poly = polyDiv32(poly, divisor, n)
				if poly == 0 {
					return factors
				}
			} else {
				break
			}
		}
	}
	if poly > 1 {
		factors = append(factors, uint32(poly))
	}
	return factors
}

func degree32(p uint32) int {
	if p == 0 {
		return -1
	}
	d := 0
	for p > 1 {
		d++
		p >>= 1
	}
	return d
}

func polyMod32(a, b uint64) uint64 {
	db := degree64(b)
	for degree64(a) >= db {
		a ^= b << uint(degree64(a)-db)
	}
	return a
}

func polyDiv32(a uint32, b uint32, n int) uint32 {
	p := uint64(a)
	bExtended := uint64(b) | (uint64(1) << uint(n))
	db := degree64(bExtended)
	for degree64(p) >= db {
		p ^= bExtended << uint(degree64(p)-db)
	}
	return uint32(p)
}

func degree64(p uint64) int {
	if p == 0 {
		return -1
	}
	d := 0
	for p > 1 {
		d++
		p >>= 1
	}
	return d
}
