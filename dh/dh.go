package dh

import (
	"crypto/sha256"
	"math/big"
	"math/rand"
	"time"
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
	pub := modPow(s.Params.G, priv, s.Params.P)
	return &Party{
		params:  s.Params,
		private: priv,
		Public:  pub,
	}
}

func (s *Service) SharedSecret(party *Party, otherPublic *big.Int) *big.Int {
	return modPow(otherPublic, party.private, s.Params.P)
}

func DeriveKey(secret *big.Int, keyLen int) []byte {
	h := sha256.Sum256(secret.Bytes())
	return h[:keyLen]
}

func safePrime(bits int) *big.Int {
	for {
		max := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
		q := new(big.Int).Rand(rng, max)
		q.SetBit(q, bits-2, 1)
		q.SetBit(q, 0, 1)
		if !millerRabin(q, 0.9999) {
			continue
		}
		p := new(big.Int).Add(new(big.Int).Lsh(q, 1), big.NewInt(1))
		if millerRabin(p, 0.9999) {
			return p
		}
	}
}

func modPow(base, exp, m *big.Int) *big.Int {
	if m.Cmp(big.NewInt(1)) == 0 {
		return big.NewInt(0)
	}
	result := big.NewInt(1)
	base = new(big.Int).Mod(base, m)
	exp = new(big.Int).Set(exp)
	for exp.Sign() > 0 {
		if exp.Bit(0) == 1 {
			result.Mul(result, base)
			result.Mod(result, m)
		}
		exp.Rsh(exp, 1)
		base.Mul(base, base)
		base.Mod(base, m)
	}
	return result
}

func millerRabin(n *big.Int, minProb float64) bool {
	switch n.Cmp(big.NewInt(1)) {
	case -1, 0:
		return false
	}
	if n.Cmp(big.NewInt(2)) == 0 || n.Cmp(big.NewInt(3)) == 0 {
		return true
	}
	if n.Bit(0) == 0 {
		return false
	}
	s, d := decompose(n)
	k := roundsNeeded(minProb)
	nMinus2 := new(big.Int).Sub(n, big.NewInt(2))
	for i := 0; i < k; i++ {
		a := new(big.Int).Rand(rng, nMinus2)
		a.Add(a, big.NewInt(2))
		if !testRound(n, a, s, d) {
			return false
		}
	}
	return true
}

func testRound(n, a *big.Int, s int, d *big.Int) bool {
	one := big.NewInt(1)
	nMinus1 := new(big.Int).Sub(n, one)
	x := modPow(a, d, n)
	if x.Cmp(one) == 0 || x.Cmp(nMinus1) == 0 {
		return true
	}
	for i := 0; i < s-1; i++ {
		x = modPow(x, big.NewInt(2), n)
		if x.Cmp(nMinus1) == 0 {
			return true
		}
		if x.Cmp(one) == 0 {
			return false
		}
	}
	return false
}

func decompose(n *big.Int) (int, *big.Int) {
	d := new(big.Int).Sub(n, big.NewInt(1))
	s := 0
	for d.Bit(0) == 0 {
		d.Rsh(d, 1)
		s++
	}
	return s, d
}

func roundsNeeded(minProb float64) int {
	k := 1
	prob := 0.5
	for prob < minProb {
		k++
		prob = 1.0 - (1.0-prob)*0.5
	}
	return k
}
