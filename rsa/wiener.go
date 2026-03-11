package rsa

import (
	"math/big"

	"courseproject/internal/mathlib"
)

type Convergent struct {
	P *big.Int
	Q *big.Int
}

type WienerResult struct {
	D           *big.Int
	PhiN        *big.Int
	Convergents []Convergent
}

type WienerService struct{}

func NewWienerService() *WienerService {
	return &WienerService{}
}

func (ws *WienerService) Attack(e, n *big.Int) WienerResult {
	cf := continuedFraction(e, n)
	convs := buildConvergents(cf)
	result := WienerResult{Convergents: convs}

	for _, conv := range convs {
		k := conv.P
		d := conv.Q

		if k.Sign() == 0 {
			continue
		}

		edMinus1 := new(big.Int).Mul(e, d)
		edMinus1.Sub(edMinus1, big.NewInt(1))
		if new(big.Int).Mod(edMinus1, k).Sign() != 0 {
			continue
		}
		phi := new(big.Int).Div(edMinus1, k)
		if phi.Sign() <= 0 || phi.Cmp(n) >= 0 {
			continue
		}

		sum := new(big.Int).Sub(n, phi)
		sum.Add(sum, big.NewInt(1))
		disc := new(big.Int).Mul(sum, sum)
		disc.Sub(disc, new(big.Int).Mul(big.NewInt(4), n))
		if disc.Sign() < 0 {
			continue
		}
		sqrtDisc := mathlib.Isqrt(disc)
		if new(big.Int).Mul(sqrtDisc, sqrtDisc).Cmp(disc) != 0 {
			continue
		}

		result.D = new(big.Int).Set(d)
		result.PhiN = new(big.Int).Set(phi)
		return result
	}

	return result
}

func continuedFraction(a, b *big.Int) []*big.Int {
	a = new(big.Int).Set(a)
	b = new(big.Int).Set(b)
	var cf []*big.Int
	for b.Sign() != 0 {
		q := new(big.Int).Div(a, b)
		cf = append(cf, q)
		a, b = b, new(big.Int).Mod(a, b)
	}
	return cf
}

func buildConvergents(cf []*big.Int) []Convergent {
	convs := make([]Convergent, len(cf))
	for i, a := range cf {
		var p, q *big.Int
		switch i {
		case 0:
			p = new(big.Int).Set(a)
			q = big.NewInt(1)
		case 1:
			p = new(big.Int).Add(new(big.Int).Mul(a, cf[0]), big.NewInt(1))
			q = new(big.Int).Set(a)
		default:
			p = new(big.Int).Add(
				new(big.Int).Mul(a, convs[i-1].P),
				convs[i-2].P,
			)
			q = new(big.Int).Add(
				new(big.Int).Mul(a, convs[i-1].Q),
				convs[i-2].Q,
			)
		}
		convs[i] = Convergent{P: p, Q: q}
	}
	return convs
}
