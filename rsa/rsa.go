package rsa

import (
	"encoding/binary"
	"math/big"
	"math/rand"
	"os"
	"time"

	"courseproject/internal/mathlib"
	"courseproject/internal/parallel"
	"courseproject/internal/primes"
)

type PrimalityTestType int

const (
	Fermat PrimalityTestType = iota
	SolovayStrassen
	MillerRabin
)

type PublicKey struct {
	E *big.Int
	N *big.Int
}

type PrivateKey struct {
	D *big.Int
	N *big.Int
}

type KeyPair struct {
	Public  PublicKey
	Private PrivateKey
}

type KeyGenerator struct {
	tester  primes.PrimalityTester
	minProb float64
	bitLen  int
	rng     *rand.Rand
}

func newKeyGenerator(testType PrimalityTestType, minProb float64, bitLen int) *KeyGenerator {
	var tester primes.PrimalityTester
	switch testType {
	case Fermat:
		tester = primes.NewFermat()
	case SolovayStrassen:
		tester = primes.NewSolovayStrassen()
	default:
		tester = primes.NewMillerRabin()
	}
	return &KeyGenerator{
		tester:  tester,
		minProb: minProb,
		bitLen:  bitLen,
		rng:     rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

func (kg *KeyGenerator) generatePrime(bits int) *big.Int {
	for {
		p := new(big.Int).Rand(kg.rng, new(big.Int).Lsh(big.NewInt(1), uint(bits)))
		p.SetBit(p, bits-1, 1)
		p.SetBit(p, 0, 1)
		if kg.tester.Test(p, kg.minProb) {
			return p
		}
	}
}

func (kg *KeyGenerator) GenerateKeyPair() KeyPair {
	halfBits := kg.bitLen / 2
	e := big.NewInt(65537)

	fermatThreshold := new(big.Int).Lsh(big.NewInt(1), uint(halfBits-100))
	wienerThreshold := new(big.Int).Lsh(big.NewInt(1), uint(kg.bitLen/4))

	for {
		p := kg.generatePrime(halfBits)
		q := kg.generatePrime(halfBits)
		if p.Cmp(q) == 0 {
			continue
		}
		diff := new(big.Int).Abs(new(big.Int).Sub(p, q))
		if diff.Cmp(fermatThreshold) < 0 {
			continue
		}
		n := new(big.Int).Mul(p, q)
		phi := new(big.Int).Mul(
			new(big.Int).Sub(p, big.NewInt(1)),
			new(big.Int).Sub(q, big.NewInt(1)),
		)
		if mathlib.GCD(e, phi).Cmp(big.NewInt(1)) != 0 {
			continue
		}
		d := mathlib.ModInverse(e, phi)
		if d == nil {
			continue
		}
		if d.Cmp(wienerThreshold) <= 0 {
			continue
		}
		return KeyPair{
			Public:  PublicKey{E: new(big.Int).Set(e), N: n},
			Private: PrivateKey{D: d, N: n},
		}
	}
}

func (kg *KeyGenerator) GenerateWeakKey() (PublicKey, PrivateKey) {
	halfBits := kg.bitLen / 2
	for {
		p := kg.generatePrime(halfBits)
		q := kg.generatePrime(halfBits)
		if p.Cmp(q) == 0 {
			continue
		}
		n := new(big.Int).Mul(p, q)
		phi := new(big.Int).Mul(
			new(big.Int).Sub(p, big.NewInt(1)),
			new(big.Int).Sub(q, big.NewInt(1)),
		)
		limit := big.NewInt(1 << 20)
		d := new(big.Int).Rand(kg.rng, limit)
		d.Add(d, big.NewInt(3))
		if mathlib.GCD(d, phi).Cmp(big.NewInt(1)) != 0 {
			continue
		}
		e := mathlib.ModInverse(d, phi)
		if e == nil || e.Cmp(n) >= 0 {
			continue
		}
		return PublicKey{E: e, N: n}, PrivateKey{D: d, N: n}
	}
}

type Service struct {
	KeyGen *KeyGenerator
}

func NewService(testType PrimalityTestType, minProb float64, bitLen int) *Service {
	return &Service{KeyGen: newKeyGenerator(testType, minProb, bitLen)}
}

func nBytes(n *big.Int) int {
	return (n.BitLen() + 7) / 8
}

func plainBlockSize(n *big.Int) int {
	return nBytes(n) - 1
}

func encryptBlock(block []byte, pub PublicKey) []byte {
	m := new(big.Int).SetBytes(block)
	c := mathlib.ModPow(m, pub.E, pub.N)
	out := make([]byte, nBytes(pub.N))
	cb := c.Bytes()
	copy(out[len(out)-len(cb):], cb)
	return out
}

func decryptBlock(block []byte, priv PrivateKey) []byte {
	c := new(big.Int).SetBytes(block)
	m := mathlib.ModPow(c, priv.D, priv.N)
	out := make([]byte, plainBlockSize(priv.N))
	mb := m.Bytes()
	copy(out[len(out)-len(mb):], mb)
	return out
}

func (s *Service) Encrypt(data []byte, pub PublicKey) <-chan []byte {
	return parallel.Run(func() []byte {
		pbs := plainBlockSize(pub.N)
		cbs := nBytes(pub.N)

		padded := data
		if rem := len(data) % pbs; rem != 0 {
			padded = append(append([]byte(nil), data...), make([]byte, pbs-rem)...)
		}
		nBlocks := len(padded) / pbs
		if nBlocks == 0 {
			header := make([]byte, 8)
			binary.BigEndian.PutUint64(header, 0)
			return header
		}

		cipherBlocks := make([][]byte, nBlocks)
		parallel.Process(nBlocks, func(i int) {
			cipherBlocks[i] = encryptBlock(padded[i*pbs:(i+1)*pbs], pub)
		})

		header := make([]byte, 8)
		binary.BigEndian.PutUint64(header, uint64(len(data)))
		out := make([]byte, 0, 8+nBlocks*cbs)
		out = append(out, header...)
		for _, b := range cipherBlocks {
			out = append(out, b...)
		}
		return out
	})
}

func (s *Service) Decrypt(data []byte, priv PrivateKey) <-chan []byte {
	return parallel.Run(func() []byte {
		origLen := int(binary.BigEndian.Uint64(data[:8]))
		data = data[8:]
		cbs := nBytes(priv.N)
		pbs := plainBlockSize(priv.N)
		nBlocks := len(data) / cbs

		plainBlocks := make([][]byte, nBlocks)
		parallel.Process(nBlocks, func(i int) {
			plainBlocks[i] = decryptBlock(data[i*cbs:(i+1)*cbs], priv)
		})

		result := make([]byte, 0, nBlocks*pbs)
		for _, b := range plainBlocks {
			result = append(result, b...)
		}
		if origLen > len(result) {
			origLen = len(result)
		}
		return result[:origLen]
	})
}

func (s *Service) EncryptFile(src, dst string, pub PublicKey) <-chan error {
	return parallel.Run(func() error {
		data, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		ct := <-s.Encrypt(data, pub)
		return os.WriteFile(dst, ct, 0644)
	})
}

func (s *Service) DecryptFile(src, dst string, priv PrivateKey) <-chan error {
	return parallel.Run(func() error {
		data, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		pt := <-s.Decrypt(data, priv)
		return os.WriteFile(dst, pt, 0644)
	})
}
