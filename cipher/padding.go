package cipher

import (
	"math/rand"
	"time"
)

var rng = rand.New(rand.NewSource(time.Now().UnixNano()))

func pad(data []byte, blockSize int, mode PaddingMode) []byte {
	padLen := blockSize - (len(data) % blockSize)
	if padLen == blockSize && mode == Zeros {
		return data
	}
	padded := make([]byte, len(data)+padLen)
	copy(padded, data)
	switch mode {
	case Zeros:
	case ANSIX923:
		padded[len(padded)-1] = byte(padLen)
	case PKCS7:
		for i := len(data); i < len(padded); i++ {
			padded[i] = byte(padLen)
		}
	case ISO10126:
		for i := len(data); i < len(padded)-1; i++ {
			padded[i] = byte(rng.Intn(256))
		}
		padded[len(padded)-1] = byte(padLen)
	}
	return padded
}

func unpad(data []byte, blockSize int, mode PaddingMode) []byte {
	if len(data) == 0 {
		return data
	}
	switch mode {
	case Zeros:
		i := len(data) - 1
		for i >= 0 && data[i] == 0 {
			i--
		}
		return data[:i+1]
	case ANSIX923, PKCS7, ISO10126:
		padLen := int(data[len(data)-1])
		if padLen == 0 || padLen > blockSize || padLen > len(data) {
			return data
		}
		return data[:len(data)-padLen]
	}
	return data
}
