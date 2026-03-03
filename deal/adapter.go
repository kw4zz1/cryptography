package deal

import (
	"courseproject/cipher"
	"courseproject/des"
)

type desAdapter struct{}

func newDESAdapter() cipher.RoundTransformer {
	return &desAdapter{}
}

func (a *desAdapter) Transform(block []byte, roundKey []byte) []byte {
	d := des.NewDES()
	d.SetRoundKeys(roundKey)
	return d.Encrypt(block)
}
