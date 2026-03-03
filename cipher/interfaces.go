package cipher

type KeyExpander interface {
	ExpandKey(key []byte) [][]byte
}

type RoundTransformer interface {
	Transform(block []byte, roundKey []byte) []byte
}

type SymmetricCipher interface {
	SetRoundKeys(key []byte)
	Encrypt(block []byte) []byte
	Decrypt(block []byte) []byte
	BlockSize() int
}
