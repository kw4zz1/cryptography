package main

import (
	"bufio"
	"bytes"
	crand "crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"courseproject/cipher"
	"courseproject/deal"
	"courseproject/des"
	"courseproject/dh"
	"courseproject/internal/gf256"
	"courseproject/rc4"
	"courseproject/rc5"
	"courseproject/rijndael"
	myrsa "courseproject/rsa"
	"courseproject/tdes"
)

const (
	inputDir  = "testdata/input"
	outputDir = "testdata/output"
)

var stdin = bufio.NewScanner(os.Stdin)

func readLine(prompt string) string {
	fmt.Print(prompt)
	if !stdin.Scan() {
		fmt.Println()
		os.Exit(0)
	}
	return strings.TrimSpace(stdin.Text())
}

func pick(title string, options []string) int {
	fmt.Println(title)
	for i, o := range options {
		fmt.Printf("  %2d. %s\n", i+1, o)
	}
	for {
		s := readLine("   > ")
		var n int
		if _, err := fmt.Sscan(s, &n); err == nil && n >= 1 && n <= len(options) {
			return n - 1
		}
		fmt.Printf("  enter 1..%d\n", len(options))
	}
}

type cipherEntry struct {
	label     string
	keySize   int
	blockSize int
	newCipher func() cipher.SymmetricCipher
}

var catalogue = []cipherEntry{
	{"DES       (block 8B,  key  8B)", 8, 8, func() cipher.SymmetricCipher { return des.NewDES() }},
	{"3DES-128  (block 8B,  key 16B)", 16, 8, func() cipher.SymmetricCipher { return tdes.NewTripleDES() }},
	{"3DES-192  (block 8B,  key 24B)", 24, 8, func() cipher.SymmetricCipher { return tdes.NewTripleDES() }},
	{"DEAL-128  (block 16B, key 16B)", 16, 16, func() cipher.SymmetricCipher { return deal.NewDEAL() }},
	{"DEAL-192  (block 16B, key 24B)", 24, 16, func() cipher.SymmetricCipher { return deal.NewDEAL() }},
	{"DEAL-256  (block 16B, key 32B)", 32, 16, func() cipher.SymmetricCipher { return deal.NewDEAL() }},
	{"RC5-16    (block 4B,  key  8B)", 8, 4, func() cipher.SymmetricCipher { return rc5.New(16, 12) }},
	{"RC5-32    (block 8B,  key 16B)", 16, 8, func() cipher.SymmetricCipher { return rc5.New(32, 12) }},
	{"RC5-64    (block 16B, key 24B)", 24, 16, func() cipher.SymmetricCipher { return rc5.New(64, 12) }},
}

var modeLabels = []string{"ECB", "CBC", "PCBC", "CFB", "OFB", "CTR", "RandomDelta"}
var modeVals = []cipher.CipherMode{
	cipher.ECB, cipher.CBC, cipher.PCBC, cipher.CFB, cipher.OFB, cipher.CTR, cipher.RandomDelta,
}

var padLabels = []string{"Zeros", "ANSI X9.23", "PKCS7", "ISO 10126"}
var padVals = []cipher.PaddingMode{
	cipher.Zeros, cipher.ANSIX923, cipher.PKCS7, cipher.ISO10126,
}

func catalogueLabels() []string {
	s := make([]string, len(catalogue))
	for i, c := range catalogue {
		s[i] = c.label
	}
	return s
}

func ensureOut() { os.MkdirAll(outputDir, 0755) }

func listFiles(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() {
			files = append(files, e.Name())
		}
	}
	return files
}

func pickFile(dir, title string) string {
	files := listFiles(dir)
	opts := make([]string, len(files)+1)
	for i, f := range files {
		info, _ := os.Stat(filepath.Join(dir, f))
		var sz string
		if info != nil {
			sz = fmt.Sprintf("  (%d B)", info.Size())
		}
		opts[i] = f + sz
	}
	opts[len(files)] = "enter custom path..."
	idx := pick(title, opts)
	if idx == len(files) {
		return readLine("  path: ")
	}
	return filepath.Join(dir, files[idx])
}

func encOutPath(src string) string {
	return filepath.Join(outputDir, filepath.Base(src)+".enc")
}

func decOutPath(src string) string {
	base := filepath.Base(src)
	name := strings.TrimSuffix(base, ".enc")
	return filepath.Join(outputDir, name+".dec")
}

func previewBytes(data []byte) string {
	n := 24
	if len(data) < n {
		n = len(data)
	}
	if n == 0 {
		return "(empty)"
	}
	s := fmt.Sprintf("%X", data[:n])
	if len(data) > 24 {
		s += "..."
	}
	return s
}

func readKeyHex(size int) []byte {
	for {
		s := readLine(fmt.Sprintf("  key (%d bytes hex, Enter = random): ", size))
		if s == "" {
			k := make([]byte, size)
			if _, err := crand.Read(k); err != nil {
				panic(err)
			}
			fmt.Printf("  generated key: %X\n", k)
			return k
		}
		b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
		if err == nil && len(b) == size {
			return b
		}
		fmt.Printf("  need exactly %d bytes as hex (got %d)\n", size, len(b))
	}
}

func defaultIV(size int) []byte {
	iv := make([]byte, size)
	for i := range iv {
		iv[i] = byte(0x10 + i)
	}
	return iv
}

func blockCipherMenu() {
	fmt.Println()
	ce := catalogue[pick("Algorithm:", catalogueLabels())]
	mi := pick("Mode:", modeLabels)
	pi := pick("Padding:", padLabels)
	key := readKeyHex(ce.keySize)
	iv := defaultIV(ce.blockSize)
	mode := modeVals[mi]
	pad := padVals[pi]
	fmt.Printf("\n  cipher: %s  mode: %s  padding: %s\n  key: %X\n\n",
		ce.label, modeLabels[mi], padLabels[pi], key)
	for {
		op := pick("Operation:", []string{
			"Encrypt text -> ciphertext hex",
			"Decrypt hex  -> plaintext",
			"Encrypt file from testdata/input",
			"Decrypt file from testdata/output",
			"Back",
		})
		fmt.Println()
		switch op {
		case 0:
			text := readLine("  plaintext: ")
			ctx := cipher.NewCipherContext(ce.newCipher(), key, mode, pad, iv)
			res := <-ctx.Encrypt([]byte(text))
			if res.Err != nil {
				fmt.Println("  error:", res.Err)
			} else {
				fmt.Printf("  ciphertext (%d bytes): %X\n", len(res.Data), res.Data)
			}
		case 1:
			h := readLine("  ciphertext hex: ")
			data, err := hex.DecodeString(strings.ReplaceAll(h, " ", ""))
			if err != nil {
				fmt.Println("  invalid hex:", err)
				continue
			}
			ctx := cipher.NewCipherContext(ce.newCipher(), key, mode, pad, iv)
			res := <-ctx.Decrypt(data)
			if res.Err != nil {
				fmt.Println("  error:", res.Err)
			} else {
				fmt.Printf("  plaintext (%d bytes): %q\n", len(res.Data), res.Data)
			}
		case 2:
			ensureOut()
			src := pickFile(inputDir, "Source file:")
			dst := encOutPath(src)
			origData, err := os.ReadFile(src)
			if err != nil {
				fmt.Println("  read error:", err)
				continue
			}
			ctx := cipher.NewCipherContext(ce.newCipher(), key, mode, pad, iv)
			res := <-ctx.Encrypt(origData)
			if res.Err != nil {
				fmt.Println("  encrypt error:", res.Err)
				continue
			}
			if e := os.WriteFile(dst, res.Data, 0644); e != nil {
				fmt.Println("  write error:", e)
				continue
			}
			fmt.Printf("  original:  %s  (%d B)\n", src, len(origData))
			fmt.Printf("  encrypted: %s  (%d B)\n", dst, len(res.Data))
			fmt.Printf("  preview:   %s\n", previewBytes(res.Data))
		case 3:
			ensureOut()
			src := pickFile(outputDir, "Encrypted file:")
			dst := decOutPath(src)
			encData, err := os.ReadFile(src)
			if err != nil {
				fmt.Println("  read error:", err)
				continue
			}
			ctx := cipher.NewCipherContext(ce.newCipher(), key, mode, pad, iv)
			res := <-ctx.Decrypt(encData)
			if res.Err != nil {
				fmt.Println("  decrypt error:", res.Err)
				continue
			}
			if e := os.WriteFile(dst, res.Data, 0644); e != nil {
				fmt.Println("  write error:", e)
				continue
			}
			fmt.Printf("  decrypted: %s  (%d B)\n", dst, len(res.Data))
			fmt.Printf("  preview:   %s\n", previewBytes(res.Data))
			origName := strings.TrimSuffix(filepath.Base(src), ".enc")
			origPath := filepath.Join(inputDir, origName)
			if origData, e := os.ReadFile(origPath); e == nil {
				if bytes.Equal(origData, res.Data) {
					fmt.Printf("  vs original %s: match OK\n", origPath)
				} else {
					fmt.Printf("  vs original %s: MISMATCH\n", origPath)
				}
			}
		case 4:
			return
		}
		fmt.Println()
	}
}

func rc4Menu() {
	fmt.Println()
	keyStr := readLine("  key (text, Enter = random 16 bytes): ")
	var key []byte
	if keyStr == "" {
		key = make([]byte, 16)
		if _, err := crand.Read(key); err != nil {
			panic(err)
		}
		fmt.Printf("  generated key: %X\n", key)
	} else {
		key = []byte(keyStr)
	}
	svc := rc4.NewService(key)
	fmt.Printf("  key hex: %X\n\n", key)
	for {
		op := pick("Operation:", []string{
			"Encrypt text -> ciphertext hex",
			"Decrypt hex  -> plaintext",
			"Encrypt file from testdata/input",
			"Decrypt file from testdata/output",
			"Back",
		})
		fmt.Println()
		switch op {
		case 0:
			text := readLine("  plaintext: ")
			res := <-svc.Encrypt([]byte(text))
			if res.Err != nil {
				fmt.Println("  error:", res.Err)
			} else {
				fmt.Printf("  ciphertext (%d bytes): %X\n", len(res.Data), res.Data)
			}
		case 1:
			h := readLine("  ciphertext hex: ")
			data, err := hex.DecodeString(strings.ReplaceAll(h, " ", ""))
			if err != nil {
				fmt.Println("  invalid hex:", err)
				continue
			}
			res := <-svc.Decrypt(data)
			if res.Err != nil {
				fmt.Println("  error:", res.Err)
			} else {
				fmt.Printf("  plaintext (%d bytes): %q\n", len(res.Data), res.Data)
			}
		case 2:
			ensureOut()
			src := pickFile(inputDir, "Source file:")
			dst := encOutPath(src)
			if err := <-svc.EncryptFile(src, dst); err != nil {
				fmt.Println("  error:", err)
				continue
			}
			si, _ := os.Stat(src)
			di, _ := os.Stat(dst)
			encData, _ := os.ReadFile(dst)
			fmt.Printf("  original:  %s  (%d B)\n", src, si.Size())
			fmt.Printf("  encrypted: %s  (%d B)\n", dst, di.Size())
			fmt.Printf("  preview:   %s\n", previewBytes(encData))
		case 3:
			ensureOut()
			src := pickFile(outputDir, "Encrypted file:")
			dst := decOutPath(src)
			if err := <-svc.DecryptFile(src, dst); err != nil {
				fmt.Println("  error:", err)
				continue
			}
			decData, _ := os.ReadFile(dst)
			di, _ := os.Stat(dst)
			fmt.Printf("  decrypted: %s  (%d B)\n", dst, di.Size())
			fmt.Printf("  preview:   %s\n", previewBytes(decData))
			origName := strings.TrimSuffix(filepath.Base(src), ".enc")
			origPath := filepath.Join(inputDir, origName)
			if origData, e := os.ReadFile(origPath); e == nil {
				if bytes.Equal(origData, decData) {
					fmt.Printf("  vs original %s: match OK\n", origPath)
				} else {
					fmt.Printf("  vs original %s: MISMATCH\n", origPath)
				}
			}
		case 4:
			return
		}
		fmt.Println()
	}
}

func dhMenu() {
	fmt.Println()
	bi := pick("Prime size:", []string{
		"256 bits  (fast, for demo)",
		"512 bits",
		"1024 bits (slow)",
	})
	bits := []int{256, 512, 1024}[bi]

	fmt.Printf("\n--- step 1: key exchange ---\n")
	fmt.Printf("  generating %d-bit safe prime p = 2q+1 ...\n", bits)
	svc := dh.NewService(bits)
	fmt.Printf("  p = %X\n  g = %d\n\n", svc.Params.P, svc.Params.G)

	alice := svc.NewParty()
	bob := svc.NewParty()
	fmt.Printf("  Alice  private: (secret)   A = g^a mod p = %X\n", alice.Public)
	fmt.Printf("  Bob    private: (secret)   B = g^b mod p = %X\n", bob.Public)
	fmt.Println("  [Alice sends A to Bob, Bob sends B to Alice — over insecure channel]")

	sa := svc.SharedSecret(alice, bob.Public)
	sb := svc.SharedSecret(bob, alice.Public)
	fmt.Printf("\n  Alice computes  B^a mod p = %X\n", sa)
	fmt.Printf("  Bob   computes  A^b mod p = %X\n", sb)
	if sa.Cmp(sb) != 0 {
		fmt.Println("  shared secret: FAIL")
		return
	}
	fmt.Println("  shared secret: equal  OK")

	fmt.Printf("\n--- step 2: key derivation ---\n")
	ce := catalogue[pick("  Cipher:", catalogueLabels())]
	key := dh.DeriveKey(sa, ce.keySize)
	fmt.Printf("  SHA-256(secret)[:%d] = %X\n", ce.keySize, key)
	fmt.Printf("  Both Alice and Bob independently derive the same key.\n")

	fmt.Printf("\n--- step 3: Alice encrypts a file ---\n")
	ensureOut()
	src := pickFile(inputDir, "  File to transfer:")
	origData, err := os.ReadFile(src)
	if err != nil {
		fmt.Println("  read error:", err)
		return
	}
	encPath := encOutPath(src)
	iv := defaultIV(ce.blockSize)
	ctx := cipher.NewCipherContext(ce.newCipher(), key, cipher.CBC, cipher.PKCS7, iv)
	enc := <-ctx.Encrypt(origData)
	if enc.Err != nil {
		fmt.Println("  encrypt error:", enc.Err)
		return
	}
	if e := os.WriteFile(encPath, enc.Data, 0644); e != nil {
		fmt.Println("  write error:", e)
		return
	}
	fmt.Printf("  original:  %s  (%d B)\n", src, len(origData))
	fmt.Printf("  encrypted: %s  (%d B)\n", encPath, len(enc.Data))
	fmt.Printf("  preview ciphertext:  %s\n", previewBytes(enc.Data))

	fmt.Printf("\n--- step 4: Bob decrypts the file ---\n")
	decPath := decOutPath(encPath)
	ctx2 := cipher.NewCipherContext(ce.newCipher(), key, cipher.CBC, cipher.PKCS7, iv)
	dec := <-ctx2.Decrypt(enc.Data)
	if dec.Err != nil {
		fmt.Println("  decrypt error:", dec.Err)
		return
	}
	if e := os.WriteFile(decPath, dec.Data, 0644); e != nil {
		fmt.Println("  write error:", e)
		return
	}
	fmt.Printf("  decrypted: %s  (%d B)\n", decPath, len(dec.Data))
	fmt.Printf("  preview decrypted:   %s\n", previewBytes(dec.Data))

	fmt.Printf("\n--- step 5: verification ---\n")
	if bytes.Equal(origData, dec.Data) {
		fmt.Println("  original == decrypted: OK")
	} else {
		fmt.Println("  original != decrypted: FAIL")
	}
}

func selfTests() {
	fmt.Println()
	fmt.Printf("  %d ciphers x %d modes x %d paddings\n",
		len(catalogue), len(modeVals), len(padVals))
	pt := []byte("Self-test plaintext — testing 1234!")
	ok, fail := 0, 0
	for _, ce := range catalogue {
		key := make([]byte, ce.keySize)
		for i := range key {
			key[i] = byte(i + 1)
		}
		iv := defaultIV(ce.blockSize)
		for mi, mode := range modeVals {
			for pi, pad := range padVals {
				ctx := cipher.NewCipherContext(ce.newCipher(), key, mode, pad, iv)
				enc := <-ctx.Encrypt(pt)
				if enc.Err != nil {
					fmt.Printf("  FAIL %s / %s / %s\n", ce.label, modeLabels[mi], padLabels[pi])
					fail++
					continue
				}
				ctx2 := cipher.NewCipherContext(ce.newCipher(), key, mode, pad, iv)
				dec := <-ctx2.Decrypt(enc.Data)
				if dec.Err != nil || !bytes.Equal(pt, dec.Data) {
					fmt.Printf("  FAIL %s / %s / %s\n", ce.label, modeLabels[mi], padLabels[pi])
					fail++
				} else {
					ok++
				}
			}
		}
	}
	rc4svc := rc4.NewService([]byte("testkey"))
	for _, msg := range [][]byte{[]byte("hello"), bytes.Repeat([]byte{0xAB}, 64)} {
		enc := <-rc4svc.Encrypt(msg)
		if enc.Err != nil {
			fail++
			continue
		}
		dec := <-rc4svc.Decrypt(enc.Data)
		if dec.Err != nil || !bytes.Equal(msg, dec.Data) {
			fail++
		} else {
			ok++
		}
	}
	dhSvc := dh.NewService(256)
	pa := dhSvc.NewParty()
	pb := dhSvc.NewParty()
	sa := dhSvc.SharedSecret(pa, pb.Public)
	sb := dhSvc.SharedSecret(pb, pa.Public)
	if sa.Cmp(sb) == 0 {
		ok++
	} else {
		fail++
	}

	rok, rfail := rijndaelSelfTests()
	ok += rok
	fail += rfail

	fmt.Printf("  result: %d OK,  %d FAIL\n", ok, fail)
}

func rijndaelMenu() {
	fmt.Println()

	blockIdx := pick("Block size:", []string{"128 bits (16 B)", "192 bits (24 B)", "256 bits (32 B)"})
	blockBits := []int{128, 192, 256}[blockIdx]

	keyIdx := pick("Key size:", []string{"128 bits (16 B)", "192 bits (24 B)", "256 bits (32 B)"})
	keyBits := []int{128, 192, 256}[keyIdx]

	irrPolys := gf256.AllIrreducible()
	polyOpts := make([]string, len(irrPolys))
	for i, p := range irrPolys {
		star := ""
		if p == rijndael.DefaultMod {
			star = "  ← AES default"
		}
		polyOpts[i] = fmt.Sprintf("0x%02X%s", p, star)
	}
	polyIdx := pick(fmt.Sprintf("Irreducible polynomial mod GF(2^8) (%d total):", len(irrPolys)), polyOpts)
	mod := irrPolys[polyIdx]

	r, err := rijndael.New(blockBits, keyBits, mod)
	if err != nil {
		fmt.Println("  error:", err)
		return
	}

	mi := pick("Mode:", modeLabels)
	pi := pick("Padding:", padLabels)
	key := readKeyHex(keyBits / 8)
	iv := defaultIV(blockBits / 8)
	mode := modeVals[mi]
	pad := padVals[pi]

	fmt.Printf("\n  Rijndael  block=%d  key=%d  mod=0x%02X  mode=%s  padding=%s\n  key: %X\n\n",
		blockBits, keyBits, mod, modeLabels[mi], padLabels[pi], key)

	ctx := cipher.NewCipherContext(r, key, mode, pad, iv)

	for {
		op := pick("Operation:", []string{
			"Encrypt text -> ciphertext hex",
			"Decrypt hex  -> plaintext",
			"Encrypt file from testdata/input",
			"Decrypt file from testdata/output",
			"Show all 30 irreducible polynomials",
			"Back",
		})
		fmt.Println()
		switch op {
		case 0:
			text := readLine("  plaintext: ")
			res := <-ctx.Encrypt([]byte(text))
			if res.Err != nil {
				fmt.Println("  error:", res.Err)
			} else {
				fmt.Printf("  ciphertext (%d bytes): %X\n", len(res.Data), res.Data)
			}
		case 1:
			h := readLine("  ciphertext hex: ")
			data, err := hex.DecodeString(strings.ReplaceAll(h, " ", ""))
			if err != nil {
				fmt.Println("  invalid hex:", err)
				continue
			}
			res := <-ctx.Decrypt(data)
			if res.Err != nil {
				fmt.Println("  error:", res.Err)
			} else {
				fmt.Printf("  plaintext (%d bytes): %q\n", len(res.Data), res.Data)
			}
		case 2:
			ensureOut()
			src := pickFile(inputDir, "Source file:")
			dst := encOutPath(src)
			origData, err := os.ReadFile(src)
			if err != nil {
				fmt.Println("  read error:", err)
				continue
			}
			res := <-ctx.Encrypt(origData)
			if res.Err != nil {
				fmt.Println("  encrypt error:", res.Err)
				continue
			}
			if e := os.WriteFile(dst, res.Data, 0644); e != nil {
				fmt.Println("  write error:", e)
				continue
			}
			fmt.Printf("  original:  %s  (%d B)\n", src, len(origData))
			fmt.Printf("  encrypted: %s  (%d B)\n", dst, len(res.Data))
			fmt.Printf("  preview:   %s\n", previewBytes(res.Data))
		case 3:
			ensureOut()
			src := pickFile(outputDir, "Encrypted file:")
			dst := decOutPath(src)
			encData, err := os.ReadFile(src)
			if err != nil {
				fmt.Println("  read error:", err)
				continue
			}
			res := <-ctx.Decrypt(encData)
			if res.Err != nil {
				fmt.Println("  decrypt error:", res.Err)
				continue
			}
			if e := os.WriteFile(dst, res.Data, 0644); e != nil {
				fmt.Println("  write error:", e)
				continue
			}
			fmt.Printf("  decrypted: %s  (%d B)\n", dst, len(res.Data))
			fmt.Printf("  preview:   %s\n", previewBytes(res.Data))
			origName := strings.TrimSuffix(filepath.Base(src), ".enc")
			origPath := filepath.Join(inputDir, origName)
			if origData, e := os.ReadFile(origPath); e == nil {
				if bytes.Equal(origData, res.Data) {
					fmt.Printf("  vs original %s: match OK\n", origPath)
				} else {
					fmt.Printf("  vs original %s: MISMATCH\n", origPath)
				}
			}
		case 4:
			fmt.Printf("  All %d irreducible polynomials over GF(2^8):\n", len(irrPolys))
			for i, p := range irrPolys {
				star := ""
				if p == rijndael.DefaultMod {
					star = "  ← AES default"
				}
				fmt.Printf("  [%2d] 0x%02X%s\n", i+1, p, star)
			}
		case 5:
			return
		}
		fmt.Println()
	}
}

func rijndaelSelfTests() (ok, fail int) {
	blockSizes := []int{128, 192, 256}
	keySizes := []int{128, 192, 256}
	irrPolys := gf256.AllIrreducible()
	samplePolys := []byte{irrPolys[0], irrPolys[len(irrPolys)/2], irrPolys[len(irrPolys)-1]}
	pt := []byte("Rijndael self-test plaintext 123")

	for _, mod := range samplePolys {
		for _, bb := range blockSizes {
			for _, kb := range keySizes {
				r, err := rijndael.New(bb, kb, mod)
				if err != nil {
					fail++
					continue
				}
				key := make([]byte, kb/8)
				for i := range key {
					key[i] = byte(i + 1)
				}
				iv := defaultIV(bb / 8)
				for mi, mode := range modeVals {
					for pi, pad := range padVals {
						ctx := cipher.NewCipherContext(r, key, mode, pad, iv)
						enc := <-ctx.Encrypt(pt)
						if enc.Err != nil {
							fmt.Printf("  FAIL Rijndael b=%d k=%d mod=0x%02X / %s / %s: %v\n",
								bb, kb, mod, modeLabels[mi], padLabels[pi], enc.Err)
							fail++
							continue
						}
						r2, _ := rijndael.New(bb, kb, mod)
						ctx2 := cipher.NewCipherContext(r2, key, mode, pad, iv)
						dec := <-ctx2.Decrypt(enc.Data)
						if dec.Err != nil || !bytes.Equal(pt, dec.Data) {
							fmt.Printf("  FAIL Rijndael b=%d k=%d mod=0x%02X / %s / %s\n",
								bb, kb, mod, modeLabels[mi], padLabels[pi])
							fail++
						} else {
							ok++
						}
					}
				}
			}
		}
	}
	return
}

func rsaMenu() {
	fmt.Println()

	testIdx := pick("Primality test:", []string{
		"Fermat",
		"Solovay-Strassen",
		"Miller-Rabin  (recommended)",
	})
	testType := []myrsa.PrimalityTestType{
		myrsa.Fermat, myrsa.SolovayStrassen, myrsa.MillerRabin,
	}[testIdx]

	bitsIdx := pick("Key size:", []string{
		"512 bits   (fast, for demo)",
		"1024 bits",
	})
	keyBits := []int{512, 1024}[bitsIdx]

	svc := myrsa.NewService(testType, 0.9999, keyBits)
	wienerSvc := myrsa.NewWienerService()

	fmt.Printf("\n--- step 1: key generation (%d-bit) ---\n", keyBits)
	fmt.Println("  generating key pair...")
	kp := svc.KeyGen.GenerateKeyPair()
	fmt.Printf("  n  = %X\n", kp.Public.N)
	fmt.Printf("  e  = %d\n", kp.Public.E)
	fmt.Printf("  d  (%d bits, secret)\n", kp.Private.D.BitLen())

	fmt.Printf("\n--- step 2: encrypt a file ---\n")
	ensureOut()
	src := pickFile(inputDir, "  File to encrypt:")
	origData, err := os.ReadFile(src)
	if err != nil {
		fmt.Println("  read error:", err)
		return
	}
	encPath := encOutPath(src)
	if e := <-svc.EncryptFile(src, encPath, kp.Public); e != nil {
		fmt.Println("  encrypt error:", e)
		return
	}
	encData, _ := os.ReadFile(encPath)
	fmt.Printf("  original:  %s  (%d B)\n", src, len(origData))
	fmt.Printf("  encrypted: %s  (%d B)\n", encPath, len(encData))
	fmt.Printf("  preview ciphertext:  %s\n", previewBytes(encData[8:]))

	fmt.Printf("\n--- step 3: decrypt the file ---\n")
	decPath := decOutPath(encPath)
	if e := <-svc.DecryptFile(encPath, decPath, kp.Private); e != nil {
		fmt.Println("  decrypt error:", e)
		return
	}
	decData, _ := os.ReadFile(decPath)
	fmt.Printf("  decrypted: %s  (%d B)\n", decPath, len(decData))
	fmt.Printf("  preview decrypted:   %s\n", previewBytes(decData))

	fmt.Printf("\n--- step 4: verification ---\n")
	if bytes.Equal(origData, decData) {
		fmt.Println("  original == decrypted: OK")
	} else {
		fmt.Println("  original != decrypted: FAIL")
	}

	fmt.Printf("\n--- step 5: Wiener attack on strong key (should fail) ---\n")
	res := wienerSvc.Attack(kp.Public.E, kp.Public.N)
	fmt.Printf("  convergents computed: %d\n", len(res.Convergents))
	if res.D != nil {
		fmt.Printf("  attack SUCCEEDED (unexpected): d = %X\n", res.D)
	} else {
		fmt.Println("  attack failed — key is protected  OK")
	}

	fmt.Printf("\n--- step 6: Wiener attack on deliberately weak key ---\n")
	fmt.Println("  generating 512-bit weak key (d < 2^20)...")
	weakSvc := myrsa.NewService(myrsa.MillerRabin, 0.9999, 512)
	wPub, wPriv := weakSvc.KeyGen.GenerateWeakKey()
	fmt.Printf("  weak n  = %X\n", wPub.N)
	fmt.Printf("  weak e  = %X\n", wPub.E)
	fmt.Printf("  actual d = %d  (%d bits, secret)\n", wPriv.D, wPriv.D.BitLen())
	wRes := wienerSvc.Attack(wPub.E, wPub.N)
	fmt.Printf("  convergents computed: %d\n", len(wRes.Convergents))
	if wRes.D != nil {
		fmt.Printf("  attack SUCCEEDED: recovered d = %d\n", wRes.D)
		fmt.Printf("  φ(n) = %X\n", wRes.PhiN)
		if wRes.D.Cmp(wPriv.D) == 0 {
			fmt.Println("  recovered d == actual d: OK")
		} else {
			fmt.Println("  recovered d != actual d: MISMATCH")
		}
	} else {
		fmt.Println("  attack failed (unexpected for weak key)")
	}
}

func main() {
	fmt.Println("____________")
	fmt.Println("ДЕМОНСТРАЦИЯ")
	fmt.Println("____________")
	for {
		fmt.Println()
		op := pick("Main menu:", []string{
			"Block cipher  (DES / 3DES / DEAL / RC5)",
			"Stream cipher (RC4)",
			"Diffie-Hellman key exchange",
			"Rijndael  (AES / all block+key sizes / all polynomials)",
			"RSA  (encrypt / decrypt / Wiener attack)",
			"Self-tests",
			"Exit",
		})
		switch op {
		case 0:
			blockCipherMenu()
		case 1:
			rc4Menu()
		case 2:
			dhMenu()
		case 3:
			rijndaelMenu()
		case 4:
			rsaMenu()
		case 5:
			selfTests()
		case 6:
			return
		}
	}
}
