package tdes

import "courseproject/des"

type TripleDES struct {
	des1 *des.DES
	des2 *des.DES
	des3 *des.DES
}

func NewTripleDES() *TripleDES {
	return &TripleDES{
		des1: des.NewDES(),
		des2: des.NewDES(),
		des3: des.NewDES(),
	}
}

func (t *TripleDES) SetRoundKeys(key []byte) {
	t.des1.SetRoundKeys(key[0:8])
	t.des2.SetRoundKeys(key[8:16])
	if len(key) >= 24 {
		t.des3.SetRoundKeys(key[16:24])
	} else {
		t.des3.SetRoundKeys(key[0:8])
	}
}

func (t *TripleDES) BlockSize() int {
	return 8
}

func (t *TripleDES) Encrypt(block []byte) []byte {
	return t.des3.Encrypt(t.des2.Decrypt(t.des1.Encrypt(block)))
}

func (t *TripleDES) Decrypt(block []byte) []byte {
	return t.des1.Decrypt(t.des2.Encrypt(t.des3.Decrypt(block)))
}
