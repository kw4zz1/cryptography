package deal

import (
	"courseproject/internal/feistel"
)

type DEAL struct {
	network *feistel.Network
}

func NewDEAL() *DEAL {
	return &DEAL{
		network: feistel.NewNetwork(&keyExpander{}, newDESAdapter(), 16),
	}
}

func (d *DEAL) SetRoundKeys(key []byte) {
	d.network.SetRoundKeys(key)
}

func (d *DEAL) BlockSize() int {
	return 16
}

func (d *DEAL) Encrypt(block []byte) []byte {
	return d.network.Encrypt(block)
}

func (d *DEAL) Decrypt(block []byte) []byte {
	return d.network.Decrypt(block)
}
