package deal

import (
	"encoding/binary"

	"courseproject/des"
)

type keyExpander struct{}

func (ke *keyExpander) ExpandKey(key []byte) [][]byte {
	rounds := 6
	if len(key) == 32 {
		rounds = 8
	}

	n := len(key) / 8
	parts := make([][]byte, n)
	for i := range parts {
		parts[i] = key[i*8 : (i+1)*8]
	}

	d := des.NewDES()
	roundKeys := make([][]byte, rounds)
	for i := range roundKeys {
		c := make([]byte, 8)
		binary.BigEndian.PutUint64(c, uint64(i+1))
		d.SetRoundKeys(parts[i%n])
		roundKeys[i] = d.Encrypt(c)
	}
	return roundKeys
}
