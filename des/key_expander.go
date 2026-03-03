package des

import "courseproject/internal/primitives"

type KeyExpander struct{}

func (ke *KeyExpander) ExpandKey(key []byte) [][]byte {
	cd := primitives.PermuteBits(key, pc1[:], false, 1)

	c := extractBits(cd, 0, 28)
	d := extractBits(cd, 28, 28)

	roundKeys := make([][]byte, 16)
	for i := 0; i < 16; i++ {
		c = rotateLeft28(c, shifts[i])
		d = rotateLeft28(d, shifts[i])

		merged := mergeBits(c, d, 28)
		roundKeys[i] = primitives.PermuteBits(merged, pc2[:], false, 1)
	}
	return roundKeys
}

func extractBits(data []byte, offset, count int) []byte {
	result := make([]byte, (count+7)/8)
	for i := 0; i < count; i++ {
		byteIdx := (offset + i) / 8
		bitPos := 7 - ((offset + i) % 8)
		bit := (data[byteIdx] >> bitPos) & 1
		dstByte := i / 8
		dstBit := 7 - (i % 8)
		result[dstByte] |= bit << dstBit
	}
	return result
}

func mergeBits(a, b []byte, bitsEach int) []byte {
	total := bitsEach * 2
	result := make([]byte, (total+7)/8)
	for i := 0; i < bitsEach; i++ {
		srcByte := i / 8
		srcBit := 7 - (i % 8)
		bit := (a[srcByte] >> srcBit) & 1
		dstByte := i / 8
		dstBit := 7 - (i % 8)
		result[dstByte] |= bit << dstBit
	}
	for i := 0; i < bitsEach; i++ {
		srcByte := i / 8
		srcBit := 7 - (i % 8)
		bit := (b[srcByte] >> srcBit) & 1
		dstPos := bitsEach + i
		dstByte := dstPos / 8
		dstBit := 7 - (dstPos % 8)
		result[dstByte] |= bit << dstBit
	}
	return result
}

func rotateLeft28(data []byte, n int) []byte {
	bits := make([]byte, 28)
	for i := 0; i < 28; i++ {
		byteIdx := i / 8
		bitPos := 7 - (i % 8)
		bits[i] = (data[byteIdx] >> bitPos) & 1
	}
	rotated := make([]byte, 28)
	for i := 0; i < 28; i++ {
		rotated[i] = bits[(i+n)%28]
	}
	result := make([]byte, 4)
	for i := 0; i < 28; i++ {
		dstByte := i / 8
		dstBit := 7 - (i % 8)
		result[dstByte] |= rotated[i] << dstBit
	}
	return result
}
