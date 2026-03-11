package rijndael

import (
	"courseproject/internal/gf256"
)

const DefaultMod = byte(0x1B)

type Rijndael struct {
	blockWords int
	keyWords   int
	field      *gf256.Field
	sbox       [256]byte
	sboxInv    [256]byte
	sboxReady  bool
	roundKeys  [][]byte
}

func New(blockBits, keyBits int, mod byte) (*Rijndael, error) {
	if blockBits != 128 && blockBits != 192 && blockBits != 256 {
		panic("rijndael: blockBits must be 128, 192, or 256")
	}
	if keyBits != 128 && keyBits != 192 && keyBits != 256 {
		panic("rijndael: keyBits must be 128, 192, or 256")
	}
	f, err := gf256.New(mod)
	if err != nil {
		return nil, err
	}
	return &Rijndael{
		blockWords: blockBits / 32,
		keyWords:   keyBits / 32,
		field:      f,
	}, nil
}

func NewDefault(blockBits, keyBits int) *Rijndael {
	r, err := New(blockBits, keyBits, DefaultMod)
	if err != nil {
		panic(err)
	}
	return r
}

func (r *Rijndael) BlockSize() int {
	return r.blockWords * 4
}

func (r *Rijndael) numRounds() int {
	max := r.blockWords
	if r.keyWords > max {
		max = r.keyWords
	}
	return max + 6
}

func (r *Rijndael) initSbox() {
	if r.sboxReady {
		return
	}
	for i := 0; i < 256; i++ {
		var inv byte
		if i != 0 {
			inv = r.field.Inv(byte(i))
		}
		r.sbox[i] = affine(inv)
		r.sboxInv[r.sbox[i]] = byte(i)
	}
	r.sboxReady = true
}

func affine(b byte) byte {
	result := byte(0x63)
	for i := 0; i < 8; i++ {
		bit := (b>>uint(i))&1 ^
			(b>>uint((i+4)%8))&1 ^
			(b>>uint((i+5)%8))&1 ^
			(b>>uint((i+6)%8))&1 ^
			(b>>uint((i+7)%8))&1
		result ^= bit << uint(i)
	}
	return result
}

func (r *Rijndael) subBytes(state []byte) {
	for i := range state {
		state[i] = r.sbox[state[i]]
	}
}

func (r *Rijndael) subBytesInv(state []byte) {
	for i := range state {
		state[i] = r.sboxInv[state[i]]
	}
}

func (r *Rijndael) shiftRows(state []byte) {
	nb := r.blockWords
	tmp := make([]byte, nb*4)
	for row := 0; row < 4; row++ {
		shift := shiftAmount(row, nb)
		for col := 0; col < nb; col++ {
			tmp[row+4*col] = state[row+4*((col+shift)%nb)]
		}
	}
	copy(state, tmp)
}

func (r *Rijndael) shiftRowsInv(state []byte) {
	nb := r.blockWords
	tmp := make([]byte, nb*4)
	for row := 0; row < 4; row++ {
		shift := shiftAmount(row, nb)
		for col := 0; col < nb; col++ {
			tmp[row+4*((col+shift)%nb)] = state[row+4*col]
		}
	}
	copy(state, tmp)
}

func shiftAmount(row, nb int) int {
	if nb == 8 {
		return []int{0, 1, 3, 4}[row]
	}
	return row
}

func (r *Rijndael) mixColumn(col []byte) []byte {
	f := r.field
	a := col[0]
	b := col[1]
	c := col[2]
	d := col[3]
	x2a := f.Mul(a, 2)
	x2b := f.Mul(b, 2)
	x2c := f.Mul(c, 2)
	x2d := f.Mul(d, 2)
	return []byte{
		x2a ^ f.Mul(b, 3) ^ c ^ d,
		a ^ x2b ^ f.Mul(c, 3) ^ d,
		a ^ b ^ x2c ^ f.Mul(d, 3),
		f.Mul(a, 3) ^ b ^ c ^ x2d,
	}
}

func (r *Rijndael) mixColumnInv(col []byte) []byte {
	f := r.field
	a := col[0]
	b := col[1]
	c := col[2]
	d := col[3]
	return []byte{
		f.Mul(a, 0x0e) ^ f.Mul(b, 0x0b) ^ f.Mul(c, 0x0d) ^ f.Mul(d, 0x09),
		f.Mul(a, 0x09) ^ f.Mul(b, 0x0e) ^ f.Mul(c, 0x0b) ^ f.Mul(d, 0x0d),
		f.Mul(a, 0x0d) ^ f.Mul(b, 0x09) ^ f.Mul(c, 0x0e) ^ f.Mul(d, 0x0b),
		f.Mul(a, 0x0b) ^ f.Mul(b, 0x0d) ^ f.Mul(c, 0x09) ^ f.Mul(d, 0x0e),
	}
}

func (r *Rijndael) mixColumns(state []byte) {
	nb := r.blockWords
	for col := 0; col < nb; col++ {
		c := []byte{state[4*col], state[4*col+1], state[4*col+2], state[4*col+3]}
		mixed := r.mixColumn(c)
		state[4*col] = mixed[0]
		state[4*col+1] = mixed[1]
		state[4*col+2] = mixed[2]
		state[4*col+3] = mixed[3]
	}
}

func (r *Rijndael) mixColumnsInv(state []byte) {
	nb := r.blockWords
	for col := 0; col < nb; col++ {
		c := []byte{state[4*col], state[4*col+1], state[4*col+2], state[4*col+3]}
		mixed := r.mixColumnInv(c)
		state[4*col] = mixed[0]
		state[4*col+1] = mixed[1]
		state[4*col+2] = mixed[2]
		state[4*col+3] = mixed[3]
	}
}

func addRoundKey(state, roundKey []byte) {
	for i := range state {
		state[i] ^= roundKey[i]
	}
}

func (r *Rijndael) subWord(w [4]byte) [4]byte {
	return [4]byte{r.sbox[w[0]], r.sbox[w[1]], r.sbox[w[2]], r.sbox[w[3]]}
}

func rotWord(w [4]byte) [4]byte {
	return [4]byte{w[1], w[2], w[3], w[0]}
}

func (r *Rijndael) keyExpansion(key []byte) [][]byte {
	nk := r.keyWords
	nb := r.blockWords
	nr := r.numRounds()
	totalWords := nb * (nr + 1)

	w := make([][4]byte, totalWords)
	for i := 0; i < nk; i++ {
		w[i] = [4]byte{key[4*i], key[4*i+1], key[4*i+2], key[4*i+3]}
	}

	rcon := r.rconTable(totalWords/nk + 1)

	for i := nk; i < totalWords; i++ {
		temp := w[i-1]
		if i%nk == 0 {
			temp = r.subWord(rotWord(temp))
			ri := i/nk - 1
			temp[0] ^= rcon[ri]
		} else if nk > 6 && i%nk == 4 {
			temp = r.subWord(temp)
		}
		w[i] = [4]byte{
			w[i-nk][0] ^ temp[0],
			w[i-nk][1] ^ temp[1],
			w[i-nk][2] ^ temp[2],
			w[i-nk][3] ^ temp[3],
		}
	}

	roundKeys := make([][]byte, nr+1)
	for round := 0; round <= nr; round++ {
		rk := make([]byte, nb*4)
		for col := 0; col < nb; col++ {
			rk[4*col] = w[round*nb+col][0]
			rk[4*col+1] = w[round*nb+col][1]
			rk[4*col+2] = w[round*nb+col][2]
			rk[4*col+3] = w[round*nb+col][3]
		}
		roundKeys[round] = rk
	}
	return roundKeys
}

func (r *Rijndael) rconTable(n int) []byte {
	rcon := make([]byte, n)
	rcon[0] = 1
	for i := 1; i < n; i++ {
		rcon[i] = r.field.Mul(rcon[i-1], 2)
	}
	return rcon
}

func (r *Rijndael) SetRoundKeys(key []byte) {
	r.initSbox()
	r.roundKeys = r.keyExpansion(key)
}

func (r *Rijndael) Encrypt(block []byte) []byte {
	nr := r.numRounds()
	state := make([]byte, len(block))
	copy(state, block)

	addRoundKey(state, r.roundKeys[0])

	for round := 1; round < nr; round++ {
		r.subBytes(state)
		r.shiftRows(state)
		r.mixColumns(state)
		addRoundKey(state, r.roundKeys[round])
	}

	r.subBytes(state)
	r.shiftRows(state)
	addRoundKey(state, r.roundKeys[nr])

	return state
}

func (r *Rijndael) Decrypt(block []byte) []byte {
	nr := r.numRounds()
	state := make([]byte, len(block))
	copy(state, block)

	addRoundKey(state, r.roundKeys[nr])
	r.shiftRowsInv(state)
	r.subBytesInv(state)

	for round := nr - 1; round >= 1; round-- {
		addRoundKey(state, r.roundKeys[round])
		r.mixColumnsInv(state)
		r.shiftRowsInv(state)
		r.subBytesInv(state)
	}

	addRoundKey(state, r.roundKeys[0])

	return state
}
