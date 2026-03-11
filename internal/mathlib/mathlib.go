package mathlib

import "math/big"

func ModPow(base, exp, m *big.Int) *big.Int {
	if m.Cmp(big.NewInt(1)) == 0 {
		return new(big.Int)
	}
	result := big.NewInt(1)
	b := new(big.Int).Mod(base, m)
	e := new(big.Int).Set(exp)
	for e.Sign() > 0 {
		if e.Bit(0) == 1 {
			result.Mul(result, b)
			result.Mod(result, m)
		}
		e.Rsh(e, 1)
		b.Mul(b, b)
		b.Mod(b, m)
	}
	return result
}

func GCD(a, b *big.Int) *big.Int {
	x := new(big.Int).Abs(a)
	y := new(big.Int).Abs(b)
	for y.Sign() != 0 {
		x, y = y, new(big.Int).Mod(x, y)
	}
	return x
}

func ExtGCD(a, b *big.Int) (gcd, x, y *big.Int) {
	oldR, r := new(big.Int).Set(a), new(big.Int).Set(b)
	oldS, s := big.NewInt(1), big.NewInt(0)
	oldT, t := big.NewInt(0), big.NewInt(1)
	for r.Sign() != 0 {
		q := new(big.Int).Div(oldR, r)
		oldR, r = r, new(big.Int).Sub(oldR, new(big.Int).Mul(q, r))
		oldS, s = s, new(big.Int).Sub(oldS, new(big.Int).Mul(q, s))
		oldT, t = t, new(big.Int).Sub(oldT, new(big.Int).Mul(q, t))
	}
	return oldR, oldS, oldT
}

func ModInverse(a, n *big.Int) *big.Int {
	g, x, _ := ExtGCD(a, n)
	if g.Cmp(big.NewInt(1)) != 0 {
		return nil
	}
	result := new(big.Int).Mod(x, n)
	if result.Sign() < 0 {
		result.Add(result, n)
	}
	return result
}

func Legendre(a, p *big.Int) int {
	a = new(big.Int).Mod(a, p)
	if a.Sign() == 0 {
		return 0
	}
	exp := new(big.Int).Sub(p, big.NewInt(1))
	exp.Rsh(exp, 1)
	result := ModPow(a, exp, p)
	if result.Cmp(big.NewInt(1)) == 0 {
		return 1
	}
	return -1
}

func Jacobi(a, n *big.Int) int {
	n = new(big.Int).Set(n)
	a = new(big.Int).Mod(a, n)
	if a.Sign() < 0 {
		a.Add(a, n)
	}
	result := 1
	for a.Sign() != 0 {
		for a.Bit(0) == 0 {
			a.Rsh(a, 1)
			r := int(new(big.Int).And(n, big.NewInt(7)).Int64())
			if r == 3 || r == 5 {
				result = -result
			}
		}
		a, n = new(big.Int).Set(n), new(big.Int).Set(a)
		aM4 := int(new(big.Int).And(a, big.NewInt(3)).Int64())
		nM4 := int(new(big.Int).And(n, big.NewInt(3)).Int64())
		if aM4 == 3 && nM4 == 3 {
			result = -result
		}
		a.Mod(a, n)
	}
	if n.Cmp(big.NewInt(1)) == 0 {
		return result
	}
	return 0
}

func Isqrt(n *big.Int) *big.Int {
	if n.Sign() <= 0 {
		return new(big.Int)
	}
	bits := uint(n.BitLen())
	x := new(big.Int).Lsh(big.NewInt(1), (bits+1)/2)
	for {
		y := new(big.Int).Add(x, new(big.Int).Div(n, x))
		y.Rsh(y, 1)
		if y.Cmp(x) >= 0 {
			break
		}
		x = y
	}
	return x
}
