package primes

import (
	"math"
	"math/big"
	"math/rand"
	"time"

	"courseproject/internal/mathlib"
)

var rng = rand.New(rand.NewSource(time.Now().UnixNano()))

type PrimalityTester interface {
	Test(n *big.Int, minProb float64) bool
}

type roundTester interface {
	testRound(n *big.Int) bool
	errorPerRound() float64
}

type basePrimalityTester struct {
	rt roundTester
}

func roundsNeeded(minProb, errPerRound float64) int {
	if minProb <= 0.5 {
		return 1
	}
	k := math.Log(1-minProb) / math.Log(errPerRound)
	if k < 1 {
		return 1
	}
	return int(math.Ceil(k))
}

func (b *basePrimalityTester) Test(n *big.Int, minProb float64) bool {
	switch n.Cmp(big.NewInt(2)) {
	case -1:
		return false
	case 0:
		return true
	}
	if n.Cmp(big.NewInt(3)) == 0 {
		return true
	}
	if n.Bit(0) == 0 {
		return false
	}
	k := roundsNeeded(minProb, b.rt.errorPerRound())
	for i := 0; i < k; i++ {
		if !b.rt.testRound(n) {
			return false
		}
	}
	return true
}

func randomBase(n *big.Int) *big.Int {
	limit := new(big.Int).Sub(n, big.NewInt(4))
	a := new(big.Int).Rand(rng, limit)
	a.Add(a, big.NewInt(2))
	return a
}

type FermatTester struct {
	basePrimalityTester
}

func NewFermat() *FermatTester {
	f := &FermatTester{}
	f.basePrimalityTester = basePrimalityTester{rt: f}
	return f
}

func (f *FermatTester) errorPerRound() float64 { return 0.5 }

func (f *FermatTester) testRound(n *big.Int) bool {
	a := randomBase(n)
	exp := new(big.Int).Sub(n, big.NewInt(1))
	return mathlib.ModPow(a, exp, n).Cmp(big.NewInt(1)) == 0
}

type SolovayStrassenTester struct {
	basePrimalityTester
}

func NewSolovayStrassen() *SolovayStrassenTester {
	s := &SolovayStrassenTester{}
	s.basePrimalityTester = basePrimalityTester{rt: s}
	return s
}

func (s *SolovayStrassenTester) errorPerRound() float64 { return 0.5 }

func (s *SolovayStrassenTester) testRound(n *big.Int) bool {
	a := randomBase(n)
	if mathlib.GCD(a, n).Cmp(big.NewInt(1)) != 0 {
		return false
	}
	j := mathlib.Jacobi(a, n)
	exp := new(big.Int).Sub(n, big.NewInt(1))
	exp.Rsh(exp, 1)
	result := mathlib.ModPow(a, exp, n)
	var jBig *big.Int
	if j == -1 {
		jBig = new(big.Int).Sub(n, big.NewInt(1))
	} else {
		jBig = big.NewInt(int64(j))
	}
	return result.Cmp(jBig) == 0
}

type MillerRabinTester struct {
	basePrimalityTester
}

func NewMillerRabin() *MillerRabinTester {
	m := &MillerRabinTester{}
	m.basePrimalityTester = basePrimalityTester{rt: m}
	return m
}

func (m *MillerRabinTester) errorPerRound() float64 { return 0.25 }

func (m *MillerRabinTester) testRound(n *big.Int) bool {
	nMinus1 := new(big.Int).Sub(n, big.NewInt(1))
	s := 0
	d := new(big.Int).Set(nMinus1)
	for d.Bit(0) == 0 {
		d.Rsh(d, 1)
		s++
	}
	a := randomBase(n)
	x := mathlib.ModPow(a, d, n)
	if x.Cmp(big.NewInt(1)) == 0 || x.Cmp(nMinus1) == 0 {
		return true
	}
	for i := 0; i < s-1; i++ {
		x.Mul(x, x)
		x.Mod(x, n)
		if x.Cmp(nMinus1) == 0 {
			return true
		}
	}
	return false
}
