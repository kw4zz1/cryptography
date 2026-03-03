package des

import (
	"courseproject/internal/feistel"
	"courseproject/internal/primitives"
)

type DES struct {
	network *feistel.Network
}

func NewDES() *DES {
	return &DES{
		network: feistel.NewNetwork(&KeyExpander{}, &RoundTransformer{}, 8),
	}
}

func (d *DES) SetRoundKeys(key []byte) {
	d.network.SetRoundKeys(key)
}

func (d *DES) BlockSize() int {
	return 8
}

func (d *DES) Encrypt(block []byte) []byte {
	permuted := primitives.PermuteBits(block, ip[:], false, 1)
	ciphered := d.network.Encrypt(permuted)
	return primitives.PermuteBits(ciphered, fp[:], false, 1)
}

func (d *DES) Decrypt(block []byte) []byte {
	permuted := primitives.PermuteBits(block, ip[:], false, 1)
	plain := d.network.Decrypt(permuted)
	return primitives.PermuteBits(plain, fp[:], false, 1)
}
