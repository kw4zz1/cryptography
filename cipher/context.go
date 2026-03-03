package cipher

import (
	"math/big"
	"os"

	"courseproject/internal/parallel"
)

type CipherContext struct {
	cipher    SymmetricCipher
	mode      CipherMode
	padding   PaddingMode
	iv        []byte
	extraArgs []any
}

func NewCipherContext(c SymmetricCipher, key []byte, mode CipherMode, padding PaddingMode, iv []byte, args ...any) *CipherContext {
	c.SetRoundKeys(key)
	return &CipherContext{
		cipher:    c,
		mode:      mode,
		padding:   padding,
		iv:        iv,
		extraArgs: args,
	}
}

func xorBlocks(a, b []byte) []byte {
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}

func incrementCounter(counter []byte) {
	for i := len(counter) - 1; i >= 0; i-- {
		counter[i]++
		if counter[i] != 0 {
			return
		}
	}
}

func addDelta(counter []byte, delta uint64) {
	val := uint64(0)
	for _, b := range counter {
		val = val<<8 | uint64(b)
	}
	val += delta
	for i := len(counter) - 1; i >= 0; i-- {
		counter[i] = byte(val)
		val >>= 8
	}
}

func bigIntToBytes(n *big.Int, size int) []byte {
	out := make([]byte, size)
	b := n.Bytes()
	if len(b) >= size {
		copy(out, b[len(b)-size:])
	} else {
		copy(out[size-len(b):], b)
	}
	return out
}

func counterAt(iv []byte, size, steps int) []byte {
	base := new(big.Int).SetBytes(ivOrZero(iv, size))
	base.Add(base, big.NewInt(int64(steps)))
	return bigIntToBytes(base, size)
}

func counterAtDelta(iv []byte, size, steps int, delta uint64) []byte {
	base := new(big.Int).SetBytes(ivOrZero(iv, size))
	offset := new(big.Int).Mul(big.NewInt(int64(steps)), new(big.Int).SetUint64(delta))
	base.Add(base, offset)
	return bigIntToBytes(base, size)
}

func ivOrZero(iv []byte, size int) []byte {
	clone := make([]byte, size)
	if iv != nil {
		copy(clone, iv)
	}
	return clone
}

func (ctx *CipherContext) splitBlocks(data []byte) [][]byte {
	bs := ctx.cipher.BlockSize()
	n := len(data) / bs
	blocks := make([][]byte, n)
	for i := range blocks {
		block := make([]byte, bs)
		copy(block, data[i*bs:])
		blocks[i] = block
	}
	return blocks
}

func joinBlocks(blocks [][]byte) []byte {
	if len(blocks) == 0 {
		return nil
	}
	bs := len(blocks[0])
	out := make([]byte, len(blocks)*bs)
	for i, b := range blocks {
		copy(out[i*bs:], b)
	}
	return out
}

func (ctx *CipherContext) encryptBlocks(blocks [][]byte) [][]byte {
	bs := ctx.cipher.BlockSize()
	result := make([][]byte, len(blocks))

	switch ctx.mode {
	case ECB:
		parallel.Process(len(blocks), func(i int) {
			result[i] = ctx.cipher.Encrypt(blocks[i])
		})

	case CBC:
		prev := ivOrZero(ctx.iv, bs)
		for i, block := range blocks {
			result[i] = ctx.cipher.Encrypt(xorBlocks(block, prev))
			prev = result[i]
		}

	case PCBC:
		feedback := ivOrZero(ctx.iv, bs)
		for i, block := range blocks {
			result[i] = ctx.cipher.Encrypt(xorBlocks(block, feedback))
			feedback = xorBlocks(block, result[i])
		}

	case CFB:
		prev := ivOrZero(ctx.iv, bs)
		for i, block := range blocks {
			result[i] = xorBlocks(block, ctx.cipher.Encrypt(prev))
			prev = result[i]
		}

	case OFB:
		keystream := ivOrZero(ctx.iv, bs)
		for i, block := range blocks {
			keystream = ctx.cipher.Encrypt(keystream)
			result[i] = xorBlocks(block, keystream)
		}

	case CTR:
		iv := ivOrZero(ctx.iv, bs)
		parallel.Process(len(blocks), func(i int) {
			counter := counterAt(iv, bs, i)
			result[i] = xorBlocks(blocks[i], ctx.cipher.Encrypt(counter))
		})

	case RandomDelta:
		iv := ivOrZero(ctx.iv, bs)
		delta := ctx.delta()
		parallel.Process(len(blocks), func(i int) {
			counter := counterAtDelta(iv, bs, i, delta)
			result[i] = xorBlocks(blocks[i], ctx.cipher.Encrypt(counter))
		})
	}

	return result
}

func (ctx *CipherContext) decryptBlocks(blocks [][]byte) [][]byte {
	bs := ctx.cipher.BlockSize()
	result := make([][]byte, len(blocks))

	switch ctx.mode {
	case ECB:
		parallel.Process(len(blocks), func(i int) {
			result[i] = ctx.cipher.Decrypt(blocks[i])
		})

	case CBC:
		intermediate := make([][]byte, len(blocks))
		parallel.Process(len(blocks), func(i int) {
			intermediate[i] = ctx.cipher.Decrypt(blocks[i])
		})
		prev := ivOrZero(ctx.iv, bs)
		for i := range blocks {
			result[i] = xorBlocks(intermediate[i], prev)
			prev = blocks[i]
		}

	case PCBC:
		feedback := ivOrZero(ctx.iv, bs)
		for i, block := range blocks {
			result[i] = xorBlocks(ctx.cipher.Decrypt(block), feedback)
			feedback = xorBlocks(result[i], block)
		}

	case CFB:
		keystreams := make([][]byte, len(blocks))
		iv := ivOrZero(ctx.iv, bs)
		parallel.Process(len(blocks), func(i int) {
			var prev []byte
			if i == 0 {
				prev = iv
			} else {
				prev = blocks[i-1]
			}
			keystreams[i] = ctx.cipher.Encrypt(prev)
		})
		for i := range blocks {
			result[i] = xorBlocks(blocks[i], keystreams[i])
		}

	case OFB:
		keystream := ivOrZero(ctx.iv, bs)
		for i, block := range blocks {
			keystream = ctx.cipher.Encrypt(keystream)
			result[i] = xorBlocks(block, keystream)
		}

	case CTR:
		iv := ivOrZero(ctx.iv, bs)
		parallel.Process(len(blocks), func(i int) {
			counter := counterAt(iv, bs, i)
			result[i] = xorBlocks(blocks[i], ctx.cipher.Encrypt(counter))
		})

	case RandomDelta:
		iv := ivOrZero(ctx.iv, bs)
		delta := ctx.delta()
		parallel.Process(len(blocks), func(i int) {
			counter := counterAtDelta(iv, bs, i, delta)
			result[i] = xorBlocks(blocks[i], ctx.cipher.Encrypt(counter))
		})
	}

	return result
}

func (ctx *CipherContext) delta() uint64 {
	if len(ctx.extraArgs) > 0 {
		if d, ok := ctx.extraArgs[0].(uint64); ok {
			return d
		}
	}
	return 1
}

type CipherResult struct {
	Data []byte
	Err  error
}

func (ctx *CipherContext) Encrypt(data []byte) <-chan CipherResult {
	return parallel.Run(func() CipherResult {
		padded := pad(data, ctx.cipher.BlockSize(), ctx.padding)
		return CipherResult{Data: joinBlocks(ctx.encryptBlocks(ctx.splitBlocks(padded)))}
	})
}

func (ctx *CipherContext) Decrypt(data []byte) <-chan CipherResult {
	return parallel.Run(func() CipherResult {
		joined := joinBlocks(ctx.decryptBlocks(ctx.splitBlocks(data)))
		return CipherResult{Data: unpad(joined, ctx.cipher.BlockSize(), ctx.padding)}
	})
}

func (ctx *CipherContext) EncryptFile(inputPath, outputPath string) <-chan error {
	return parallel.Run(func() error {
		data, err := os.ReadFile(inputPath)
		if err != nil {
			return err
		}
		res := <-ctx.Encrypt(data)
		if res.Err != nil {
			return res.Err
		}
		return os.WriteFile(outputPath, res.Data, 0644)
	})
}

func (ctx *CipherContext) DecryptFile(inputPath, outputPath string) <-chan error {
	return parallel.Run(func() error {
		data, err := os.ReadFile(inputPath)
		if err != nil {
			return err
		}
		res := <-ctx.Decrypt(data)
		if res.Err != nil {
			return res.Err
		}
		return os.WriteFile(outputPath, res.Data, 0644)
	})
}

func WaitAll(channels ...<-chan error) []error {
	return parallel.WaitAll(channels...)
}
