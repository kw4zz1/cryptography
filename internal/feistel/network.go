package feistel

import "courseproject/cipher"

type Network struct {
	expander    cipher.KeyExpander
	transformer cipher.RoundTransformer
	roundKeys   [][]byte
	blockSize   int
}

func NewNetwork(expander cipher.KeyExpander, transformer cipher.RoundTransformer, blockSize int) *Network {
	return &Network{
		expander:    expander,
		transformer: transformer,
		blockSize:   blockSize,
	}
}

func (n *Network) SetRoundKeys(key []byte) {
	n.roundKeys = n.expander.ExpandKey(key)
}

func (n *Network) BlockSize() int {
	return n.blockSize
}

func (n *Network) Encrypt(block []byte) []byte {
	half := len(block) / 2
	L := make([]byte, half)
	R := make([]byte, half)
	copy(L, block[:half])
	copy(R, block[half:])

	for _, rk := range n.roundKeys {
		L, R = R, xorHalves(L, n.transformer.Transform(R, rk))
	}

	result := make([]byte, len(block))
	copy(result[:half], L)
	copy(result[half:], R)
	return result
}

func (n *Network) Decrypt(block []byte) []byte {
	half := len(block) / 2
	L := make([]byte, half)
	R := make([]byte, half)
	copy(L, block[:half])
	copy(R, block[half:])

	for i := len(n.roundKeys) - 1; i >= 0; i-- {
		L, R = xorHalves(R, n.transformer.Transform(L, n.roundKeys[i])), L
	}

	result := make([]byte, len(block))
	copy(result[:half], L)
	copy(result[half:], R)
	return result
}

func xorHalves(a, b []byte) []byte {
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}
