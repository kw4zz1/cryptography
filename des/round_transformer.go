package des

import "courseproject/internal/primitives"

type RoundTransformer struct{}

func (rt *RoundTransformer) Transform(block []byte, roundKey []byte) []byte {
	expanded := primitives.PermuteBits(block, eTable[:], false, 1)

	xored := make([]byte, 6)
	for i := range xored {
		xored[i] = expanded[i] ^ roundKey[i]
	}

	sResult := applySBoxes(xored)

	return primitives.PermuteBits(sResult, pTable[:], false, 1)
}

func bit(data []byte, idx int) byte {
	return (data[idx/8] >> (7 - idx%8)) & 1
}

func applySBoxes(data []byte) []byte {
	result := make([]byte, 4)
	for s := 0; s < 8; s++ {
		o := s * 6
		row := (bit(data, o) << 1) | bit(data, o+5)
		col := (bit(data, o+1) << 3) | (bit(data, o+2) << 2) | (bit(data, o+3) << 1) | bit(data, o+4)

		val := sBoxes[s][row][col]

		outOffset := s * 4
		for b := 0; b < 4; b++ {
			v := (val >> (3 - b)) & 1
			dst := outOffset + b
			result[dst/8] |= v << (7 - dst%8)
		}
	}
	return result
}
