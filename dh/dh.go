package dh

import (
	"crypto/sha256"
	"math/big"
	"math/rand"
	"time"

	"courseproject/internal/mathlib"
	"courseproject/internal/primes"
)

var rng = rand.New(rand.NewSource(time.Now().UnixNano()))

type Params struct {
	P *big.Int
	G *big.Int
}

type Party struct {
	params  Params
	private *big.Int
	Public  *big.Int
}

type Service struct {
	Params Params
}

func NewService(bits int) *Service {
	p := safePrime(bits)
	return &Service{Params: Params{P: p, G: big.NewInt(2)}}
}

func (s *Service) NewParty() *Party {
	max := new(big.Int).Sub(s.Params.P, big.NewInt(3))
	priv := new(big.Int).Rand(rng, max)
	priv.Add(priv, big.NewInt(2))
	pub := mathlib.ModPow(s.Params.G, priv, s.Params.P)
	return &Party{
		params:  s.Params,
		private: priv,
		Public:  pub,
	}
}

func (s *Service) SharedSecret(party *Party, otherPublic *big.Int) *big.Int {
	return mathlib.ModPow(otherPublic, party.private, s.Params.P)
}

func DeriveKey(secret *big.Int, keyLen int) []byte {
	h := sha256.Sum256(secret.Bytes())
	return h[:keyLen]
}

func safePrime(bits int) *big.Int {
	mr := primes.NewMillerRabin()
	for {
		max := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
		q := new(big.Int).Rand(rng, max)
		q.SetBit(q, bits-2, 1)
		q.SetBit(q, 0, 1)
		if !mr.Test(q, 0.9999) {
			continue
		}
		p := new(big.Int).Add(new(big.Int).Lsh(q, 1), big.NewInt(1))
		if mr.Test(p, 0.9999) {
			return p
		}
	}
}
