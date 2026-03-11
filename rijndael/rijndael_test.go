package rijndael_test

import (
	"encoding/hex"
	"testing"

	"courseproject/rijndael"
)

func hexd(s string) []byte {
	b, _ := hex.DecodeString(s)
	return b
}

func TestAES128_FIPS197_B(t *testing.T) {
	key := hexd("2b7e151628aed2a6abf7158809cf4f3c")
	pt := hexd("3243f6a8885a308d313198a2e0370734")
	exp := "3925841d02dc09fbdc118597196a0b32"

	r := rijndael.NewDefault(128, 128)
	r.SetRoundKeys(key)
	ct := r.Encrypt(pt)
	if hex.EncodeToString(ct) != exp {
		t.Fatalf("AES-128 encrypt mismatch: got %X", ct)
	}
	dec := r.Decrypt(ct)
	if hex.EncodeToString(dec) != hex.EncodeToString(pt) {
		t.Fatal("AES-128 decrypt round-trip failed")
	}
}

func TestAES192_FIPS197_C2(t *testing.T) {
	key := hexd("000102030405060708090a0b0c0d0e0f1011121314151617")
	pt := hexd("00112233445566778899aabbccddeeff")
	exp := "dda97ca4864cdfe06eaf70a0ec0d7191"

	r := rijndael.NewDefault(128, 192)
	r.SetRoundKeys(key)
	ct := r.Encrypt(pt)
	if hex.EncodeToString(ct) != exp {
		t.Fatalf("AES-192 encrypt mismatch: got %X", ct)
	}
	dec := r.Decrypt(ct)
	if hex.EncodeToString(dec) != hex.EncodeToString(pt) {
		t.Fatal("AES-192 decrypt round-trip failed")
	}
}

func TestAES256_FIPS197_C3(t *testing.T) {
	key := hexd("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	pt := hexd("00112233445566778899aabbccddeeff")
	exp := "8ea2b7ca516745bfeafc49904b496089"

	r := rijndael.NewDefault(128, 256)
	r.SetRoundKeys(key)
	ct := r.Encrypt(pt)
	if hex.EncodeToString(ct) != exp {
		t.Fatalf("AES-256 encrypt mismatch: got %X", ct)
	}
	dec := r.Decrypt(ct)
	if hex.EncodeToString(dec) != hex.EncodeToString(pt) {
		t.Fatal("AES-256 decrypt round-trip failed")
	}
}

func TestRijndaelRoundTrip256Block(t *testing.T) {
	r := rijndael.NewDefault(256, 256)
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	r.SetRoundKeys(key)
	pt := make([]byte, 32)
	for i := range pt {
		pt[i] = byte(i * 3)
	}
	ct := r.Encrypt(pt)
	dec := r.Decrypt(ct)
	if hex.EncodeToString(pt) != hex.EncodeToString(dec) {
		t.Fatal("256-bit block round-trip failed")
	}
}

func TestRijndaelAltPoly(t *testing.T) {
	r, err := rijndael.New(128, 128, 0x87)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 16)
	for i := range key {
		key[i] = byte(i + 1)
	}
	r.SetRoundKeys(key)
	pt := []byte("Hello, Rijndael!")
	ct := r.Encrypt(pt)
	dec := r.Decrypt(ct)
	if string(dec) != string(pt) {
		t.Fatal("alt poly round-trip failed")
	}
}

func TestReduciblePolyError(t *testing.T) {
	_, err := rijndael.New(128, 128, 0x02)
	if err == nil {
		t.Fatal("expected error for reducible polynomial")
	}
}
