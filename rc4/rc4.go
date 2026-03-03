package rc4

import (
	"os"

	"courseproject/internal/parallel"
)

type Result struct {
	Data []byte
	Err  error
}

type Service struct {
	key []byte
}

func NewService(key []byte) *Service {
	k := make([]byte, len(key))
	copy(k, key)
	return &Service{key: k}
}

func (s *Service) Encrypt(data []byte) <-chan Result {
	return parallel.Run(func() Result {
		return Result{Data: process(data, s.key)}
	})
}

func (s *Service) Decrypt(data []byte) <-chan Result {
	return s.Encrypt(data)
}

func (s *Service) EncryptFile(src, dst string) <-chan error {
	return parallel.Run(func() error {
		data, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, process(data, s.key), 0644)
	})
}

func (s *Service) DecryptFile(src, dst string) <-chan error {
	return s.EncryptFile(src, dst)
}

func process(data, key []byte) []byte {
	s := ksa(key)
	out := make([]byte, len(data))
	i, j := 0, 0
	for n := range data {
		i = (i + 1) & 0xFF
		j = (j + int(s[i])) & 0xFF
		s[i], s[j] = s[j], s[i]
		out[n] = data[n] ^ s[(int(s[i])+int(s[j]))&0xFF]
	}
	return out
}

func ksa(key []byte) [256]byte {
	var s [256]byte
	for i := range s {
		s[i] = byte(i)
	}
	j := 0
	for i := range s {
		j = (j + int(s[i]) + int(key[i%len(key)])) & 0xFF
		s[i], s[j] = s[j], s[i]
	}
	return s
}
