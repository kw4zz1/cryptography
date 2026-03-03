package primitives

func getBit(data []byte, bitIdx int, lsbFirst bool) byte {
	byteIdx := bitIdx / 8
	bitPos := bitIdx % 8
	if !lsbFirst {
		bitPos = 7 - bitPos
	}
	return (data[byteIdx] >> bitPos) & 1
}

func setBit(data []byte, bitIdx int, val byte, lsbFirst bool) {
	byteIdx := bitIdx / 8
	bitPos := bitIdx % 8
	if !lsbFirst {
		bitPos = 7 - bitPos
	}
	data[byteIdx] |= val << bitPos
}

func PermuteBits(value []byte, pBlock []int, lsbFirst bool, startBit int) []byte {
	outputBytes := (len(pBlock) + 7) / 8
	result := make([]byte, outputBytes)

	for outIdx, srcIdx := range pBlock {
		srcIdx -= startBit
		bitVal := getBit(value, srcIdx, lsbFirst)
		setBit(result, outIdx, bitVal, lsbFirst)
	}

	return result
}
