package gf256_test

import (
	"testing"

	"courseproject/internal/gf256"
)

func TestIrreducibleCount(t *testing.T) {
	irr := gf256.AllIrreducible()
	if len(irr) != 30 {
		t.Errorf("expected 30 irreducible polynomials, got %d", len(irr))
	}
}

func TestFieldAdd(t *testing.T) {
	if gf256.Add(0x57, 0x83) != 0xD4 {
		t.Errorf("Add(0x57,0x83) != 0xD4")
	}
	if gf256.Add(0x53, 0x53) != 0 {
		t.Errorf("Add(a,a) != 0")
	}
}

func TestFieldMul(t *testing.T) {
	f := gf256.Must(0x1B)
	got := f.Mul(0x57, 0x83)
	if got != 0xC1 {
		t.Errorf("Mul(0x57, 0x83) = 0x%02X, want 0xC1", got)
	}
}

func TestFieldInv(t *testing.T) {
	f := gf256.Must(0x1B)
	for b := 1; b < 256; b++ {
		inv := f.Inv(byte(b))
		if f.Mul(byte(b), inv) != 1 {
			t.Errorf("b*Inv(b) != 1 for b=0x%02X", b)
		}
	}
}

func TestReducibleError(t *testing.T) {
	_, err := gf256.New(0x01)
	if err == nil {
		t.Error("expected error for reducible modulus 0x01")
	}
}
